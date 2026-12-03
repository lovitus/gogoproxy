package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxCertificateFileSize = 4 << 20

// LoadCertificatePair resolves each side independently. Callers may supply
// already decoded PEM or a path or base64:// reference for either side.
func LoadCertificatePair(certRef, keyRef string, certPEM, keyPEM []byte) (tls.Certificate, error) {
	read := func(ref string, data []byte) ([]byte, error) {
		if data == nil {
			if ref == "" {
				return nil, errors.New("missing PEM data or file")
			}
			decoded, inline, err := DecodeBase64Value(ref)
			if err != nil {
				return nil, err
			}
			if !inline {
				return ReadFileLimit(ref, maxCertificateFileSize)
			}
			data = decoded
		}
		if len(data) > maxCertificateFileSize {
			return nil, fmt.Errorf("PEM exceeds %d bytes", maxCertificateFileSize)
		}
		return data, nil
	}
	certPEM, err := read(certRef, certPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read certificate: %w", err)
	}
	keyPEM, err = read(keyRef, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read private key: %w", err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// Keygen generates a self-signed CA cert and key, or a cert signed by a CA.
// proxy keygen -C proxy              -> generates proxy.crt + proxy.key
// proxy keygen -s -C proxy -c child  -> signs child.crt + child.key with proxy CA
func GenerateCert(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("certificate name is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	if err := WriteCertificatePair(name, certDER, key); err != nil {
		return err
	}
	fmt.Printf("generated: %s.crt  %s.key\n", name, name)
	return nil
}

// SignCert signs a new cert with the given CA cert/key files.
func SignCert(caName, childName, commonName string) error {
	caName = strings.TrimSpace(caName)
	childName = strings.TrimSpace(childName)
	if caName == "" || childName == "" {
		return fmt.Errorf("CA and child certificate names are required")
	}
	if filepath.Clean(caName) == filepath.Clean(childName) {
		return fmt.Errorf("child certificate must not overwrite the CA")
	}
	caCertPEM, err := ReadFileLimit(caName+".crt", maxCertificateFileSize)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	caKeyPEM, err := ReadFileLimit(caName+".key", maxCertificateFileSize)
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}
	caBlock, _ := pem.Decode(caCertPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		return fmt.Errorf("parse CA cert: no CERTIFICATE PEM block")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil {
		return fmt.Errorf("parse CA key: no private key PEM block")
	}
	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}
	if !caCert.IsCA || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("configured certificate is not a signing CA")
	}
	if !caKey.PublicKey.Equal(caCert.PublicKey) {
		return fmt.Errorf("CA certificate and private key do not match")
	}
	now := time.Now()
	if now.Before(caCert.NotBefore) || now.After(caCert.NotAfter) {
		return fmt.Errorf("CA certificate is not currently valid")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	if commonName == "" {
		commonName = childName
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return err
	}
	notAfter := now.Add(10 * 365 * 24 * time.Hour)
	if caCert.NotAfter.Before(notAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	setCertificateIdentity(tmpl, commonName)
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	if err := WriteCertificatePair(childName, certDER, key); err != nil {
		return err
	}
	fmt.Printf("generated: %s.crt  %s.key (signed by %s)\n", childName, childName, caName)
	return nil
}

// WriteCertificatePair installs a new pair without overwriting either file.
func WriteCertificatePair(prefix string, certDER []byte, key *ecdsa.PrivateKey) error {
	if key == nil || len(certDER) == 0 {
		return errors.New("missing certificate or private key")
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPath, certPath := prefix+".key", prefix+".crt"
	stagedKey, err := stagePEM(keyPath, "EC PRIVATE KEY", keyDER, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(stagedKey)
	stagedCert, err := stagePEM(certPath, "CERTIFICATE", certDER, 0644)
	if err != nil {
		return err
	}
	defer os.Remove(stagedCert)
	// The no-replace link arbitrates concurrent generators for this prefix.
	if err := os.Link(stagedKey, keyPath); err != nil {
		return fmt.Errorf("install private key %s: %w", keyPath, err)
	}
	if err := os.Link(stagedCert, certPath); err != nil {
		keyInfo, statErr := os.Stat(stagedKey)
		current, pathErr := os.Lstat(keyPath)
		if statErr == nil && pathErr == nil && os.SameFile(keyInfo, current) {
			err = errors.Join(err, os.Remove(keyPath))
		}
		return fmt.Errorf("install certificate %s: %w", certPath, errors.Join(err, statErr, pathErr))
	}
	return nil
}

func stagePEM(path, blockType string, der []byte, mode os.FileMode) (_ string, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		err = errors.Join(err, tmp.Close())
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = tmp.Chmod(mode); err != nil {
		return "", fmt.Errorf("chmod %s: %w", path, err)
	}
	if err = pem.Encode(tmp, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		return "", fmt.Errorf("encode %s: %w", path, err)
	}
	return tmpPath, tmp.Sync()
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func setCertificateIdentity(cert *x509.Certificate, name string) {
	name = strings.TrimSpace(name)
	if ip := net.ParseIP(strings.Trim(name, "[]")); ip != nil {
		cert.IPAddresses = []net.IP{ip}
		return
	}
	if name != "" {
		cert.DNSNames = []string{name}
	}
}
