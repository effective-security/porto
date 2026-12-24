package tlsconfig_test

import (
	"crypto/tls"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestClientTLSConfig(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client-key.pem")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	for _, tc := range []struct {
		name       string
		yaml       string
		minVersion uint16
		certs      int
		roots      bool
		err        string
	}{
		{
			name:       "empty",
			yaml:       "{}",
			minVersion: tls.VersionTLS13,
		},
		{
			name:       "mutual",
			yaml:       "{cert: " + certFile + ", key: " + keyFile + ", trusted_ca: " + certFile + "}",
			minVersion: tls.VersionTLS13,
			certs:      1,
			roots:      true,
		},
		{
			name:       "tls12",
			yaml:       "{trusted_ca: " + certFile + ", min_version: '1.2'}",
			minVersion: tls.VersionTLS12,
			roots:      true,
		},
		{
			name: "unsupported version",
			yaml: "{min_version: '1.1'}",
			err:  `min_version: unsupported TLS version "1.1": use 1.2 or 1.3`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var c tlsconfig.ClientTLS
			require.NoError(t, yaml.Unmarshal([]byte(tc.yaml), &c))
			cfg, err := c.Config()
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				assert.Nil(t, cfg)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.minVersion, cfg.MinVersion)
			assert.Len(t, cfg.Certificates, tc.certs)
			assert.Equal(t, tc.roots, cfg.RootCAs != nil)
		})
	}

	t.Run("missing CA", func(t *testing.T) {
		t.Parallel()
		c := tlsconfig.ClientTLS{TrustedCAFile: filepath.Join(dir, "missing.pem")}
		cfg, err := c.Config()
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Nil(t, cfg)
	})
}
