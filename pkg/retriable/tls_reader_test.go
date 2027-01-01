package retriable_test

import (
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/retriable"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files of ClientConfig.TLS go through the reader of the caller: none of
// them is on disk.
func TestNewTLSFileReader(t *testing.T) {
	t.Parallel()

	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	files := testutils.NewFiles(map[string][]byte{
		"mem/client.pem":     cert,
		"mem/client-key.pem": key,
		"mem/roots.pem":      cert,
	})
	cfg := retriable.ClientConfig{
		Host: "https://127.0.0.1:1",
		TLS: &retriable.TLSInfo{
			CertFile:      "mem/client.pem",
			KeyFile:       "mem/client-key.pem",
			TrustedCAFile: "mem/roots.pem",
		},
	}
	_, err = retriable.New(cfg, retriable.WithTLSFileReader(files.Read))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"mem/client-key.pem",
		"mem/client.ocsp",
		"mem/client.pem",
		"mem/roots.pem",
	}, files.Names())

	refused := errors.New("not a regular file")
	files.Fail("mem/client.pem", refused)
	_, err = retriable.New(cfg, retriable.WithTLSFileReader(files.Read))
	require.ErrorIs(t, err, refused)
}
