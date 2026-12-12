//go:build providerrun

package providerrun

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// ephemeralTLS returns a tls.Config for a loopback HTTPS server and a PEM
// bundle (system roots + this cert) suitable for SSL_CERT_FILE of a child
// process that must trust the listener.
func ephemeralTLS() (serverTLS *tls.Config, trustBundlePath string, cleanup func(), err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, "", nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "haetae-provider-run-proxy"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", nil, err
	}
	serverTLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	roots.AddCert(cert)
	// Rebuild a PEM file: our cert first, then best-effort system bundle path.
	f, err := os.CreateTemp("", "haetae-provider-trust-*.pem")
	if err != nil {
		return nil, "", nil, err
	}
	path := f.Name()
	if _, err := f.Write(certPEM); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, "", nil, err
	}
	for _, sys := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		if b, rerr := os.ReadFile(sys); rerr == nil && len(b) > 0 {
			_, _ = f.Write(b)
			break
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, "", nil, err
	}
	return serverTLS, path, func() { _ = os.Remove(path) }, nil
}

// clientForTrust returns an HTTP client TLS config that trusts only the
// given server certificate PEM (plus system roots when available). Used by
// in-process callers that talk to the recording proxy.
func clientTLSFromBundle(bundlePath string) (*tls.Config, error) {
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no certificates in trust bundle")
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}
