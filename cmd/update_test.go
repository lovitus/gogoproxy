package cmd

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testUpdateRepo    = "snail007/goproxy"
	testARM64V8Name   = "proxy-linux-arm64-v8.tar.gz"
	testARM64V8SHA256 = "3bbfee1e544b19827367de461c56a99842155a0f54c590f2063b728dccb004fa"
)

type testReleaseAsset struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Route the updater's HTTPS requests to a loopback publisher, preserving Host and RequestURI.
type updateTestTransport struct{ *httptest.Server }

func (s updateTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("unexpected update scheme %q", req.URL.Scheme)
	}
	local := req.Clone(req.Context())
	local.URL.Scheme, local.URL.Host = "http", s.Listener.Addr().String()
	local.Host = req.URL.Host
	return s.Client().Transport.RoundTrip(local)
}

func serveUpdateRelease(t *testing.T, repo string, assets []testReleaseAsset, downloadURL string, archive []byte) {
	t.Helper()
	metadataURL := "https://api.github.com/repos/" + repo + "/releases/latest"
	want := []string{"GET " + metadataURL}
	if downloadURL != "" {
		want = append(want, "GET "+downloadURL)
	}
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := "https://" + r.Host + r.URL.RequestURI()
		mu.Lock()
		requests = append(requests, r.Method+" "+target)
		mu.Unlock()
		switch target {
		case metadataURL:
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(map[string]any{"tag_name": "v15.2", "assets": assets}); err != nil {
				t.Error(err)
			}
		case downloadURL:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	oldRepository, oldTransport := updateRepository, http.DefaultTransport
	updateRepository, http.DefaultTransport = repo, updateTestTransport{server}
	t.Cleanup(func() {
		updateRepository, http.DefaultTransport = oldRepository, oldTransport
		server.Close()
		if !slices.Equal(requests, want) {
			t.Errorf("update requests = %q, want %q", requests, want)
		}
	})
}

func TestUpdateReleaseAssetSelection(t *testing.T) {
	const direct = "https://github.com/snail007/goproxy/releases/download/v15.2/"
	const mirror = "https://mirrors.goproxyauth.com/"
	const fork = "https://github.com/example/fork/releases/download/v15.2/"
	genericPin := fmt.Sprintf("%x", sha256.Sum256([]byte("published generic archive")))
	generic := testReleaseAsset{"proxy-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz", "sha256:" + genericPin}
	v8 := testReleaseAsset{testARM64V8Name, "sha256:" + testARM64V8SHA256}
	invalid := "sha256:" + strings.Repeat("z", 64)
	const mismatch = "download: SHA-256 mismatch"
	others := []testReleaseAsset{
		{"proxy-linux-arm64-v8_commercial.tar.gz", generic.Digest},
		{"proxy-linux-arm64-v7.tar.gz", generic.Digest},
		{"proxy-linux-arm-v8.tar.gz", generic.Digest},
	}
	type selection struct {
		name, repo, mirrorEnv string
		assets                []testReleaseAsset
		pin, wantURL, wantErr string
	}
	cases := []selection{
		{"upstream prefers generic", testUpdateRepo, "", []testReleaseAsset{v8, generic}, genericPin, mirror + direct + generic.Name, mismatch},
		{"upstream direct", testUpdateRepo, "false", []testReleaseAsset{v8, generic}, genericPin, direct + generic.Name, mismatch},
		{"fork uses its own generic", "example/fork", "", []testReleaseAsset{v8, generic}, genericPin, fork + generic.Name, mismatch},
		{"generic digest missing", testUpdateRepo, "", []testReleaseAsset{v8, {generic.Name, ""}}, "", "", "has no SHA-256 for " + generic.Name},
		{"generic digest malformed", testUpdateRepo, "", []testReleaseAsset{v8, {generic.Name, invalid}}, "", "", "invalid SHA-256 in release metadata"},
		{"only other variants", testUpdateRepo, "", others, "", "", "has no asset"},
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
		cases = append(cases,
			selection{"v8 digest malformed", testUpdateRepo, "", append(others, testReleaseAsset{v8.Name, invalid}), "", "", "invalid SHA-256 in release metadata"},
			selection{"forced v8 rejects damaged download", testUpdateRepo, "", []testReleaseAsset{v8}, testARM64V8SHA256, mirror + direct + v8.Name, mismatch},
		)
	}
	oldVersion := Version
	Version = "v15.2"
	t.Cleanup(func() { Version = oldVersion })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("UPDATE_MIRROR", tc.mirrorEnv)
			serveUpdateRelease(t, tc.repo, tc.assets, tc.wantURL, []byte("damaged archive"))
			err := doUpdate(t.Context(), "", "latest", tc.pin, true)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("update error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestUpdateLinuxARM64V8Install(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		t.Skip("requires a native Linux/arm64 test executable")
	}
	const childEnv = "GOPROXY_TEST_ARM64_UPDATE_COPY"
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if copyPath := os.Getenv(childEnv); copyPath != "" {
		dir, err := os.Getwd()
		if err != nil || self != copyPath || self != filepath.Join(dir, "proxy") {
			t.Fatal("updater subprocess must run from its disposable copy")
		}
		data, err := os.ReadFile("release.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("UPDATE_MIRROR", "false")
		const download = "https://github.com/snail007/goproxy/releases/download/v15.2/" + testARM64V8Name
		assets := []testReleaseAsset{
			{"proxy-linux-arm64-v8_commercial.tar.gz", "sha256:53c4d5e5fb8e706d8fd1c0f4d7a56ca819520ddcc4b1fcd85fb1651659c3b346"},
			{testARM64V8Name, fmt.Sprintf("sha256:%x", sha256.Sum256(data))},
		}
		serveUpdateRelease(t, testUpdateRepo, assets, download, data)
		Version = "v15.1"
		rootCmd.SetArgs([]string{"update"})
		if err := rootCmd.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("proxy update: %v", err)
		}
		return
	}

	dir := t.TempDir()
	archive := filepath.Join(dir, "release.tar.gz")
	var wantImageSHA string
	if published := os.Getenv("GOPROXY_V152_ARM64_ARCHIVE"); published != "" {
		data, err := os.ReadFile(published)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != testARM64V8SHA256 {
			t.Fatalf("v15.2 free archive SHA-256 = %s, want %s", got, testARM64V8SHA256)
		}
		if err := os.WriteFile(archive, data, 0600); err != nil {
			t.Fatal(err)
		}
		wantImageSHA = "4613fd55284b9ff5a7050cb8bda205b592429a0f9b6d9e3ddc43a48c21c5c5a2"
	} else {
		image, err := os.ReadFile("/bin/true")
		if err != nil {
			t.Fatal(err)
		}
		if err := writeTestTarGz(archive, "proxy", image); err != nil {
			t.Fatal(err)
		}
		wantImageSHA = fmt.Sprintf("%x", sha256.Sum256(image))
	}

	runner, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "proxy")
	if err := os.WriteFile(target, runner, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, target, "-test.run=^TestUpdateLinuxARM64V8Install$")
	child.Dir, child.Env = dir, append(os.Environ(), childEnv+"="+target)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated update: %v\n%s", err, output)
	}
	installed, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(installed)); got != wantImageSHA {
		t.Fatalf("installed proxy SHA-256 = %s, want %s", got, wantImageSHA)
	}
}

func TestVersionDetectionAndComparison(t *testing.T) {
	u, err := url.Parse("https://mirrors.goproxyauth.com/https://github.com/snail007/goproxy/releases/download/v15.2/proxy-linux-amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if got := releaseVersionFromURL(u); got != "v15.2" {
		t.Fatalf("release version = %q", got)
	}
	for _, pair := range [][2]string{{"v15.2", "15.2.0"}, {"V1.0.0", "1"}, {"1.2.3+build", "v1.2.3"}} {
		if !versionsEqual(pair[0], pair[1]) {
			t.Fatalf("versionsEqual(%q, %q) = false", pair[0], pair[1])
		}
	}
	if versionsEqual("1.2.3-rc1", "1.2.3") {
		t.Fatal("prerelease must not equal final release")
	}
}

func TestForceControlsSameVersionReinstall(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	sameVersion := server.URL + "/releases/download/v" + Version + "/proxy.tar.gz"
	if err := doUpdate(t.Context(), sameVersion, "", "", false); err != nil {
		t.Fatalf("same version without force should skip: %v", err)
	}
	if err := doUpdate(t.Context(), sameVersion, "", "", true); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatal("force should bypass same-version skip and attempt the download")
	}
}

func TestLatestUpdateWithoutPlatformAsset(t *testing.T) {
	oldVersion := Version
	t.Cleanup(func() { Version = oldVersion })
	missingAsset := "release v15.2 has no asset proxy-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz"
	for _, tc := range []struct {
		name, installed string
		force           bool
		checksum, want  string
	}{
		{name: "already installed", installed: "v15.2"},
		{name: "forced reinstall", installed: "v15.2", force: true, want: missingAsset},
		{name: "upgrade needed", installed: "v15.1", want: missingAsset},
		{name: "explicit checksum", installed: "v15.2", checksum: testARM64V8SHA256, want: missingAsset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The suffix belongs to the upstream distribution. A fork still lacks a generic asset.
			serveUpdateRelease(t, "example/fork", []testReleaseAsset{{testARM64V8Name, "sha256:" + testARM64V8SHA256}}, "", nil)
			Version = tc.installed
			err := doUpdate(t.Context(), "", "latest", tc.checksum, tc.force)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("same-version check: %v", err)
				}
			} else if err == nil || err.Error() != tc.want {
				t.Fatalf("update error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSameVersionDownloadRedirect(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/latest/download/proxy.tar.gz" {
			http.Redirect(w, r, server.URL+"/releases/download/v"+Version+"/proxy.tar.gz", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	if err := doUpdate(t.Context(), server.URL+"/releases/latest/download/proxy.tar.gz", "", "", false); err != nil {
		t.Fatalf("same-version redirect: %v", err)
	}
}

func TestUnpackUpdateTarGz(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "proxy.tar.gz")
	if err := writeTestTarGz(archive, "proxy", []byte("binary")); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "proxy.new")
	if err := unpackUpdate(archive, dst, "proxy"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "binary" {
		t.Fatalf("got %q", got)
	}
}

func TestUnpackUpdateIgnoresUnrelatedExecutableEntry(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "proxy.tar.gz")
	entries := []testTarEntry{
		{name: "preinstall", mode: 0755, data: []byte("malicious")},
		{name: "proxy", mode: 0644, data: []byte("expected")},
	}
	if err := writeTestTarGzEntries(archive, entries); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "proxy.new")
	if err := unpackUpdate(archive, dst, "proxy"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "expected" {
		t.Fatalf("selected archive entry = %q", got)
	}
}

func TestValidateExecutableFormat(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExecutableFormat(self, runtime.GOOS); err != nil {
		t.Fatalf("rejected running test executable: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "binary")
	var data []byte
	switch runtime.GOOS {
	case "darwin":
		data = make([]byte, 4)
		binary.BigEndian.PutUint32(data, 0xfeedfacf)
	case "windows":
		data = []byte{'M', 'Z', 0, 0}
	default:
		data = []byte{0x7f, 'E', 'L', 'F'}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateExecutableFormat(path, runtime.GOOS); err == nil {
		t.Fatal("accepted a truncated executable containing only the magic number")
	}
	if err := os.WriteFile(path, []byte("text"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateExecutableFormat(path, runtime.GOOS); err == nil {
		t.Fatal("expected text file to be rejected")
	}
}

func TestCopyUpdateBinaryRejectsEmpty(t *testing.T) {
	if err := copyUpdateBinary(io.Discard, strings.NewReader("")); err == nil {
		t.Fatal("expected empty update binary error")
	}
}

func writeTestTarGz(path, name string, data []byte) error {
	return writeTestTarGzEntries(path, []testTarEntry{{name: name, mode: 0755, data: data}})
}

type testTarEntry struct {
	name string
	mode int64
	data []byte
}

func writeTestTarGzEntries(path string, entries []testTarEntry) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: entry.mode, Size: int64(len(entry.data))}); err != nil {
			return err
		}
		if _, err := tw.Write(entry.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}
