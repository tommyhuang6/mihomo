package mpquic

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
)

// Credentials uses a deployment-specific CA bundle, never the system CA set.
// On the server pass an empty name; on the client the DNS SAN must match.
func Credentials(ca, cert, key, name string) (*tls.Config, error) {
	b, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, errors.New("mpquic: invalid CA")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs: roots, ClientCAs: roots, ServerName: name,
		Certificates: []tls.Certificate{pair},
		NextProtos:   []string{ALPN}, MinVersion: tls.VersionTLS13,
	}, nil
}
