package transport

import (
	"crypto/tls"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files of a TLSInfo go through its reader, at the first load and at each
// reload, and a file that a reload refuses keeps the pair.
func TestTLSInfoFileReader(t *testing.T) {
	t.Parallel()

	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	files := testutils.NewFiles(map[string][]byte{
		"mem/server.pem":     cert,
		"mem/server-key.pem": key,
		"mem/roots.pem":      cert,
		"mem/client-ca.pem":  cert,
	})
	info := &TLSInfo{
		CertFile:       "mem/server.pem",
		KeyFile:        "mem/server-key.pem",
		TrustedCAFile:  "mem/roots.pem",
		ClientCAFile:   "mem/client-ca.pem",
		ClientAuthType: tls.VerifyClientCertIfGiven,
		FileReader:     files.Read,
	}
	cfg, err := info.ServerTLSWithReloader()
	require.NoError(t, err)
	t.Cleanup(info.Close)
	assert.Equal(t, []string{
		"mem/client-ca.pem",
		"mem/roots.pem",
		"mem/server-key.pem",
		"mem/server.ocsp",
		"mem/server.pem",
	}, files.Names())

	pair, err := cfg.GetCertificate(nil)
	require.NoError(t, err)
	refused := errors.New("not a regular file")
	files.Fail("mem/server-key.pem", refused)
	require.ErrorIs(t, info.tlsReloader.Reload(), refused)
	assert.Contains(t, files.Names(), "mem/server-key.pem")
	kept, err := cfg.GetCertificate(nil)
	require.NoError(t, err)
	assert.Same(t, pair, kept)
}

// Check refuses what ServerTLSWithReloader refuses, with the same error, and
// leaves no config and no reloader. TestServerTLSWithReloaderExpiredCertificate
// has the expired certificate.
func TestTLSInfoCheck(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name string
		info TLSInfo
		err  string
	}{
		{
			name: "valid",
			info: TLSInfo{
				CertFile:      serverCertFile,
				KeyFile:       serverKeyFile,
				TrustedCAFile: serverRootFile,
			},
		},
		{
			name: "missing file",
			info: TLSInfo{
				CertFile: "testdata/missing.pem",
				KeyFile:  serverKeyFile,
			},
			err: "open testdata/missing.pem: no such file or directory",
		},
		{
			name: "key of another certificate",
			info: TLSInfo{
				CertFile: serverCertFile,
				KeyFile:  mldsaKeyFile,
			},
			err: "tls: private key type does not match public key type",
		},
		{
			name: "ML-DSA with TLS 1.2",
			info: TLSInfo{
				CertFile:   mldsaCertFile,
				KeyFile:    mldsaKeyFile,
				MinVersion: tls.VersionTLS12,
			},
			err: "tls: ML-DSA certificates require TLS 1.3 as the minimum version",
		},
		{
			name: "cipher suite",
			info: TLSInfo{
				CertFile:     serverCertFile,
				KeyFile:      serverKeyFile,
				MinVersion:   tls.VersionTLS12,
				CipherSuites: []string{"unknown"},
			},
			err: `unexpected TLS cipher suite "unknown"`,
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			info := tc.info
			t.Cleanup(info.Close)
			checked := info.Check()
			assert.Nil(t, info.Config())
			assert.Nil(t, info.tlsReloader)

			_, err := info.ServerTLSWithReloader()
			if tc.err == "" {
				require.NoError(t, checked)
				require.NoError(t, err)
				return
			}
			require.EqualError(t, checked, tc.err)
			require.EqualError(t, err, tc.err)
		})
	}
}
