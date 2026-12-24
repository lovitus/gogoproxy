package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	maxUpdateArchiveSize = 256 << 20
	maxUpdateBinarySize  = 128 << 20
	updateMirrorPrefix   = "https://mirrors.goproxyauth.com/"
	upstreamUpdateRepo   = "snail007/goproxy"
)

// Hosted builds set this to their publishing repository using -ldflags.
var updateRepository string

var releaseRepositoryName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_][a-zA-Z0-9._-]*$`)

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.Flags().String("url", "", "direct download URL (overrides auto-detection)")
	updateCmd.Flags().String("version", "latest", "release version tag (e.g. v13.0.0)")
	updateCmd.Flags().String("sha256", "", "expected SHA-256 of the downloaded file")
	updateCmd.Flags().BoolP("force", "f", false, "reinstall even when the current version matches")
	updateCmd.Flags().StringP("log", "", "", "log file path")
	updateCmd.Flags().BoolP("debug", "", false, "debug logging")
	updateCmd.Flags().BoolP("warn", "", false, "only log warnings and errors")
	updateCmd.Flags().BoolP("nolog", "", false, "disable logging output")
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update proxy binary to the latest release",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		setupLogging(cmd.Flags())
		rawURL, _ := cmd.Flags().GetString("url")
		version, _ := cmd.Flags().GetString("version")
		force, _ := cmd.Flags().GetBool("force")
		checksum, _ := cmd.Flags().GetString("sha256")
		return doUpdate(cmd.Context(), rawURL, version, checksum, force)
	},
}

func configuredReleaseURL(repository, tag, asset string) string {
	direct := "https://github.com/" + repository + "/releases/download/" + url.PathEscape(tag) + "/" + url.PathEscape(asset)
	// The documented mirror belongs to the upstream distribution. Other
	// publishers only send their repository name there on explicit opt-in.
	mirror := strings.EqualFold(repository, upstreamUpdateRepo)
	switch strings.ToLower(strings.TrimSpace(os.Getenv("UPDATE_MIRROR"))) {
	case "true":
		mirror = true
	case "false":
		mirror = false
	}
	if !mirror {
		return direct
	}
	return updateMirrorPrefix + direct
}

type updateRelease struct {
	Tag    string `json:"tag_name"`
	Assets []struct{ Name, Digest string }
}

func fetchUpdateRelease(ctx context.Context, client *http.Client, repository, version string) (*updateRelease, error) {
	api := "https://api.github.com/repos/" + repository + "/releases/"
	endpoint := api + "latest"
	if version != "" && version != "latest" {
		endpoint = api + "tags/" + url.PathEscape(version)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release metadata: HTTP %d", resp.StatusCode)
	}
	var release updateRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return nil, fmt.Errorf("parse release metadata: %w", err)
	}
	if release.Tag == "" || release.Tag == "." || release.Tag == ".." || strings.ContainsAny(release.Tag, "/\\?#") ||
		(version != "" && version != "latest" && release.Tag != version) {
		return nil, errors.New("unexpected release tag in metadata")
	}
	return &release, nil
}

func (release *updateRelease) platformAsset(repository string) (string, []byte, error) {
	names := []string{fmt.Sprintf("proxy-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)}
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" && strings.EqualFold(repository, upstreamUpdateRepo) {
		names = append(names, "proxy-linux-arm64-v8.tar.gz")
	}
	for _, name := range names {
		for _, asset := range release.Assets {
			if asset.Name != name {
				continue
			}
			hash, ok := strings.CutPrefix(asset.Digest, "sha256:")
			if !ok || len(hash) != sha256.Size*2 {
				return "", nil, fmt.Errorf("release %s has no SHA-256 for %s", release.Tag, asset.Name)
			}
			digest, err := hex.DecodeString(hash)
			if err != nil {
				return "", nil, fmt.Errorf("invalid SHA-256 in release metadata for %s: %w", asset.Name, err)
			}
			return asset.Name, digest, nil
		}
	}
	return "", nil, fmt.Errorf("release %s has no asset %s", release.Tag, names[0])
}

func doUpdate(ctx context.Context, rawURL, version, checksum string, force bool) error {
	var want []byte
	if checksum != "" {
		var err error
		want, err = hex.DecodeString(checksum)
		if err != nil || len(want) != sha256.Size {
			return errors.New("invalid update SHA-256")
		}
	}
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("unsafe update redirect")
		}
		return validateUpdateURL(req.URL, want != nil)
	}}
	if rawURL == "" {
		if !releaseRepositoryName.MatchString(updateRepository) {
			return errors.New("this build has no release repository configured; supply --url and --sha256")
		}
		if version == "." || version == ".." || strings.ContainsAny(version, "/\\?#") {
			return errors.New("invalid update release tag")
		}
		if !force && version != "" && version != "latest" && versionsEqual(version, Version) {
			fmt.Printf("Already up to date (%s).\n", Version)
			return nil
		}
		release, err := fetchUpdateRelease(ctx, client, updateRepository, version)
		if err != nil {
			return err
		}
		if !force && checksum == "" && versionsEqual(release.Tag, Version) {
			fmt.Printf("Already up to date (%s). Use -f to reinstall.\n", Version)
			return nil
		}
		name, digest, err := release.platformAsset(updateRepository)
		if err != nil {
			return err
		}
		if want != nil && !bytes.Equal(want, digest) {
			return errors.New("specified SHA-256 differs from the release digest")
		}
		want = digest
		rawURL = configuredReleaseURL(updateRepository, release.Tag, name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return errors.New("invalid update URL")
	}
	if err := validateUpdateURL(req.URL, want != nil); err != nil {
		return err
	}
	if tag := releaseVersionFromURL(req.URL); !force && tag != "" && versionsEqual(tag, Version) {
		fmt.Printf("Already up to date (%s). Use -f to reinstall.\n", Version)
		return nil
	}
	fmt.Printf("Downloading proxy update from %s ...\n", req.URL.Hostname())
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxUpdateArchiveSize {
		return fmt.Errorf("download: archive is too large: %d bytes", resp.ContentLength)
	}
	if !force {
		if remoteVersion := releaseVersionFromURL(resp.Request.URL); remoteVersion != "" && versionsEqual(remoteVersion, Version) {
			fmt.Printf("Already up to date (%s). Use -f to reinstall.\n", Version)
			return nil
		}
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("eval symlinks: %w", err)
	}

	dir := filepath.Dir(exe)
	base := filepath.Base(exe)
	f, err := os.CreateTemp(dir, "."+base+".download-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpDownload := f.Name()
	defer os.Remove(tmpDownload) //nolint:errcheck
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, maxUpdateArchiveSize+1))
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync download: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close download: %w", err)
	}
	if written > maxUpdateArchiveSize {
		return fmt.Errorf("download: archive exceeds %d bytes", maxUpdateArchiveSize)
	}
	if want != nil && !bytes.Equal(hash.Sum(nil), want) {
		return errors.New("download: SHA-256 mismatch")
	}

	tmpFile, err := os.CreateTemp(dir, "."+base+".new-*")
	if err != nil {
		return fmt.Errorf("reserve new binary path: %w", err)
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close new binary placeholder: %w", err)
	}
	defer os.Remove(tmp) //nolint:errcheck
	if err := unpackUpdate(tmpDownload, tmp, base); err != nil {
		return err
	}
	if err := validateExecutableFormat(tmp, runtime.GOOS); err != nil {
		return err
	}
	mode := os.FileMode(0755)
	if info, statErr := os.Stat(exe); statErr == nil && info.Mode().Perm()&0111 != 0 {
		mode = info.Mode().Perm()
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("chmod new binary: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := replaceExecutable(tmp, exe); err != nil {
		return err
	}
	fmt.Printf("Updated successfully. Restart proxy to use the new version.\n")
	return nil
}

func replaceExecutable(staged, exe string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(staged, exe)
	}
	// A running Windows image can need renaming before its path is replaced.
	// Remove the directory only when empty. A failed rollback keeps the image.
	dir, err := os.MkdirTemp(filepath.Dir(exe), ".proxy-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	backup := filepath.Join(dir, filepath.Base(exe))
	if err := os.Rename(exe, backup); err != nil {
		return fmt.Errorf("backup current binary: %w", err)
	}
	if err := os.Rename(staged, exe); err != nil {
		if restore := os.Rename(backup, exe); restore != nil {
			return fmt.Errorf("replacement and rollback failed, original retained at %s: %w", backup, errors.Join(err, restore))
		}
		return fmt.Errorf("replace binary: %w", err)
	}
	if err := os.Remove(backup); err != nil {
		fmt.Fprintf(os.Stderr, "Updated binary installed. Previous binary retained at %s\n", backup)
	}
	return nil
}

func validateUpdateURL(u *url.URL, pinned bool) error {
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid update URL")
	}
	if u.Scheme == "https" || u.Scheme == "http" && (pinned || net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil
	}
	return errors.New("updates require HTTPS, a loopback HTTP address, or HTTP with --sha256")
}

func releaseVersionFromURL(u *url.URL) string {
	parts := strings.Split(u.Path, "/")
	for i := 0; i+1 < len(parts); i++ {
		if i > 0 && parts[i-1] == "releases" && parts[i] == "download" && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}

func versionsEqual(a, b string) bool {
	return canonicalVersion(a) == canonicalVersion(b)
}

func canonicalVersion(version string) string {
	version = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V"))
	buildIndex := strings.IndexByte(version, '+')
	if buildIndex >= 0 {
		version = version[:buildIndex]
	}
	base, suffix := version, ""
	if prerelease := strings.IndexByte(base, '-'); prerelease >= 0 {
		base, suffix = base[:prerelease], strings.ToLower(base[prerelease:])
	}
	parts := strings.Split(base, ".")
	if len(parts) > 3 {
		return strings.ToLower(version)
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return strings.ToLower(version)
		}
		parts[i] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ".") + suffix
}

func unpackUpdate(src, dst, exeName string) error {
	if strings.HasSuffix(src, ".tar.gz") || looksLikeTarGz(src) {
		return unpackTarGzBinary(src, dst, exeName)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeUpdateBinary(dst, in)
}

func looksLikeTarGz(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 0x1f && magic[1] == 0x8b
}

func unpackTarGzBinary(src, dst, exeName string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxUpdateArchiveSize + 1}
	tr := tar.NewReader(limited)
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if isUpdateBinaryName(base, exeName) {
			if found {
				return errors.New("multiple proxy binaries in update archive")
			}
			if err := writeUpdateBinary(dst, tr); err != nil {
				return err
			}
			found = true
		}
	}
	// tar EOF precedes the gzip trailer. Read through it to verify its CRC
	// and reject oversized trailing data before installing the candidate.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("verify compressed update: %w", err)
	}
	if limited.N == 0 {
		return errors.New("expanded update archive is too large")
	}
	if !found {
		return errors.New("tar.gz did not contain a proxy binary")
	}
	return nil
}

func isUpdateBinaryName(name, exeName string) bool {
	platformName := "proxy-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		platformName += ".exe"
	}
	return name == exeName || name == "proxy" || name == "proxy.exe" || name == platformName
}

func writeUpdateBinary(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755) //nolint:gosec
	if err != nil {
		return err
	}
	if err := copyUpdateBinary(out, r); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyUpdateBinary(dst io.Writer, src io.Reader) error {
	n, err := io.Copy(dst, io.LimitReader(src, maxUpdateBinarySize+1))
	if err != nil {
		return err
	}
	if n > maxUpdateBinarySize {
		return fmt.Errorf("update binary exceeds %d bytes", maxUpdateBinarySize)
	}
	if n == 0 {
		return fmt.Errorf("update binary is empty")
	}
	return nil
}
