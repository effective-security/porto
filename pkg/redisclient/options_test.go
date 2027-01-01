package redisclient_test

import (
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/redisclient"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files of client_tls go through the reader of the caller: none of them
// is on disk.
func TestNewTLSFileReader(t *testing.T) {
	t.Parallel()

	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	files := testutils.NewFiles(map[string][]byte{
		"mem/client.pem":     cert,
		"mem/client-key.pem": key,
		"mem/roots.pem":      cert,
	})
	cfg := &redisclient.Config{
		Server: unreachableServer,
		ClientTLS: &tlsconfig.ClientTLS{
			CertFile:      "mem/client.pem",
			KeyFile:       "mem/client-key.pem",
			TrustedCAFile: "mem/roots.pem",
		},
	}
	c, err := redisclient.New(cfg, redisclient.WithTLSFileReader(files.Read))
	require.NoError(t, err)
	require.NoError(t, c.Close())
	assert.Equal(t, []string{
		"mem/client-key.pem",
		"mem/client.ocsp",
		"mem/client.pem",
		"mem/roots.pem",
	}, files.Names())

	refused := errors.New("not a regular file")
	files.Fail("mem/roots.pem", refused)
	_, err = redisclient.New(cfg, redisclient.WithTLSFileReader(files.Read))
	require.ErrorIs(t, err, refused)
}

// A nil option is skipped.
func TestNewRedisClientNilOption(t *testing.T) {
	t.Parallel()

	client, err := redisclient.NewRedisClient(&redisclient.Config{Server: "redis://127.0.0.1:1/0"}, nil)
	require.NoError(t, err)
	require.NoError(t, client.Close())
}
