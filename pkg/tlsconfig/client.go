package tlsconfig

import (
	"crypto/tls"

	"github.com/cockroachdb/errors"
)

// ClientTLS is the TLS setting of a client that connects to a server, such
// as Redis: the certificate it presents, the roots it trusts and the
// protocol version it accepts. The settings of a listener are
// gserver.TLSInfo. The zero value is a client without a certificate that
// trusts the system roots.
type ClientTLS struct {
	// CertFile and KeyFile locate the PEM client certificate and its key,
	// for a server that asks for one.
	CertFile string `json:"cert,omitempty" yaml:"cert,omitempty"`
	KeyFile  string `json:"key,omitempty" yaml:"key,omitempty"`

	// TrustedCAFile locates the PEM bundle of the roots that the server
	// certificate is verified with; empty means the system roots.
	TrustedCAFile string `json:"trusted_ca,omitempty" yaml:"trusted_ca,omitempty"`

	// MinVersion is the minimum TLS version the client accepts: "1.2" or
	// "1.3" (see ParseTLSVersion). Empty means TLS 1.3. An ML-DSA client
	// certificate needs TLS 1.3.
	MinVersion string `json:"min_version,omitempty" yaml:"min_version,omitempty"`
}

// Config reads the files and returns the tls.Config of the client. The
// files are read once: use NewClientTLSWithReloader for a certificate that
// is replaced while the client runs. WithFileReader replaces os.ReadFile for
// every file.
func (c *ClientTLS) Config(opts ...Option) (*tls.Config, error) {
	cfg, err := NewClientTLSFromFiles(c.CertFile, c.KeyFile, c.TrustedCAFile, opts...)
	if err != nil {
		return nil, err
	}
	minVersion, err := ParseTLSVersion(c.MinVersion)
	if err == nil {
		err = SetMinVersion(cfg, minVersion)
	}
	if err != nil {
		return nil, errors.WithMessage(err, "min_version")
	}
	return cfg, nil
}
