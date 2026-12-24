package cmd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"goproxy/utils"
)

func resolveCertificateCommonName(requested string) (string, error) {
	if requested = strings.TrimSpace(requested); requested != "" {
		return requested, nil
	}
	random := make([]byte, 12)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate certificate name: %w", err)
	}
	return "proxy-" + hex.EncodeToString(random) + ".invalid", nil
}

func generateSelfSignedCertificate(prefix, commonName string) error {
	return generateSelfSignedCertificateWithDays(prefix, commonName, defaultKeygenDays)
}

func generateSelfSignedCertificateWithDays(prefix, commonName string, days int) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	tmpl, err := newCertificateTemplate(commonName, true, days)
	if err != nil {
		return err
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	return writeCertificatePair(prefix, certDER, key)
}

func signCertificate(caPrefix, childPrefix, commonName string) error {
	return signCertificateWithDays(caPrefix, childPrefix, commonName, defaultKeygenDays)
}

func signCertificateWithDays(caPrefix, childPrefix, commonName string, days int) error {
	caCert, err := loadCertificate(caPrefix + ".crt")
	if err != nil {
		return err
	}
	caKey, err := loadPrivateKey(caPrefix + ".key")
	if err != nil {
		return err
	}
	if !publicKeysEqual(caCert.PublicKey, caKey.Public()) {
		return fmt.Errorf("CA certificate and private key do not match")
	}
	if !caCert.IsCA || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("CA certificate is not permitted to sign certificates")
	}
	now := time.Now()
	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
		return fmt.Errorf("CA certificate is outside its validity period")
	}

	childKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate child key: %w", err)
	}
	tmpl, err := newCertificateTemplate(commonName, false, days)
	if err != nil {
		return err
	}
	if tmpl.NotBefore.Before(caCert.NotBefore) {
		tmpl.NotBefore = caCert.NotBefore
	}
	if tmpl.NotAfter.After(caCert.NotAfter) {
		tmpl.NotAfter = caCert.NotAfter
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &childKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create child certificate: %w", err)
	}
	return writeCertificatePair(childPrefix, certDER, childKey)
}

func newCertificateTemplate(commonName string, isCA bool, days int) (*x509.Certificate, error) {
	if days <= 0 {
		return nil, fmt.Errorf("certificate validity days must be positive, got %d", days)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	notBefore := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notBefore.AddDate(0, 0, days),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	if ip := net.ParseIP(strings.Trim(commonName, "[]")); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{commonName}
	}
	return tmpl, nil
}

func loadCertificate(path string) (*x509.Certificate, error) {
	raw, err := utils.ReadFileLimit(path, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("read CA certificate: no CERTIFICATE PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return cert, nil
}

func loadPrivateKey(path string) (crypto.Signer, error) {
	raw, err := utils.ReadFileLimit(path, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read CA private key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("read CA private key: no private-key PEM block in %s", path)
	}
	var parsed any
	switch block.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("parse CA private key: unsupported key type %T", parsed)
	}
	return signer, nil
}

func publicKeysEqual(a, b any) bool {
	encodedA, errA := x509.MarshalPKIXPublicKey(a)
	encodedB, errB := x509.MarshalPKIXPublicKey(b)
	return errA == nil && errB == nil && bytes.Equal(encodedA, encodedB)
}

func writeCertificatePair(prefix string, certDER []byte, key *ecdsa.PrivateKey) error {
	if err := utils.WriteCertificatePair(prefix, certDER, key); err != nil {
		return err
	}
	fmt.Printf("generated: %s.crt  %s.key\n", prefix, prefix)
	return nil
}
