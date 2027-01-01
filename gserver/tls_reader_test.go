package gserver

import (
	"os"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memTLS is a server_tls whose files only the reader of memTLSFiles has.
var memTLS = &TLSInfo{
	CertFile:      "mem/server.pem",
	KeyFile:       "mem/server-key.pem",
	TrustedCAFile: "mem/roots.pem",
	ClientCAFile:  "mem/client-ca.pem",
}

// memTLSFiles returns a reader with the files of memTLS.
func memTLSFiles(t *testing.T) *testutils.Files {
	t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		return data
	}
	return testutils.NewFiles(map[string][]byte{
		memTLS.CertFile:      read(lifecycleTLS.CertFile),
		memTLS.KeyFile:       read(lifecycleTLS.KeyFile),
		memTLS.TrustedCAFile: read(lifecycleTLS.TrustedCAFile),
		memTLS.ClientCAFile:  read(lifecycleTLS.TrustedCAFile),
	})
}

// memTLSNames are the files that a server with memTLS reads.
var memTLSNames = []string{
	"mem/client-ca.pem",
	"mem/roots.pem",
	"mem/server-key.pem",
	"mem/server.ocsp",
	"mem/server.pem",
}

// Not parallel: it runs a reloader (see lifecycle_test.go).
func TestStartWithTLSFileReader(t *testing.T) {
	cfg := &Config{
		ListenURLs: []string{"https://127.0.0.1:0"},
		ServerTLS:  memTLS,
	}
	files := memTLSFiles(t)
	srv, err := Start("tls-file-reader", cfg, discoveryContainer(t), nil, WithTLSFileReader(files.Read))
	require.NoError(t, err)
	requireClosesPromptly(t, srv)
	assert.Equal(t, memTLSNames, files.Names())

	refused := errors.New("not a regular file")
	files.Fail(memTLS.ClientCAFile, refused)
	srv, err = Start("tls-file-reader", cfg, discoveryContainer(t), nil, WithTLSFileReader(files.Read))
	require.ErrorIs(t, err, refused)
	assert.Nil(t, srv)
	requireNoReloaders(t, "Close and a failed Start must stop the reloader")
}
