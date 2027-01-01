package tlsconfig_test

import (
	"crypto/tls"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The names of the files that only the reader of a test has.
const (
	memCert   = "mem/server.pem"
	memKey    = "mem/server-key.pem"
	memStaple = "mem/server.ocsp"
	memRoots  = "mem/roots.pem"
	memCA     = "mem/client-ca.pem"
)

// memFiles returns a reader with a pair and two CA files, and no staple.
func memFiles(t *testing.T) *testutils.Files {
	t.Helper()
	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	return testutils.NewFiles(map[string][]byte{
		memCert:  cert,
		memKey:   key,
		memRoots: cert,
		memCA:    cert,
	})
}

// fileLoaders are the functions that load TLS files, with the files that
// each one reads besides the pair and its staple.
var fileLoaders = []struct {
	name    string
	caFiles []string
	load    func(opts ...tlsconfig.Option) error
}{
	{
		name: "LoadX509KeyPairWithOCSP",
		load: func(opts ...tlsconfig.Option) error {
			_, err := tlsconfig.LoadX509KeyPairWithOCSP(memCert, memKey, opts...)
			return err
		},
	},
	{
		name:    "NewServerTLSFromFiles",
		caFiles: []string{memCA, memRoots},
		load: func(opts ...tlsconfig.Option) error {
			_, err := tlsconfig.NewServerTLSFromFiles(memCert, memKey, memRoots, memCA, tls.NoClientCert, opts...)
			return err
		},
	},
	{
		name:    "NewClientTLSFromFiles",
		caFiles: []string{memRoots},
		load: func(opts ...tlsconfig.Option) error {
			_, err := tlsconfig.NewClientTLSFromFiles(memCert, memKey, memRoots, opts...)
			return err
		},
	},
	{
		name:    "ClientTLS.Config",
		caFiles: []string{memRoots},
		load: func(opts ...tlsconfig.Option) error {
			c := tlsconfig.ClientTLS{
				CertFile:      memCert,
				KeyFile:       memKey,
				TrustedCAFile: memRoots,
			}
			_, err := c.Config(opts...)
			return err
		},
	},
	{
		name: "NewKeypairReloader",
		load: func(opts ...tlsconfig.Option) error {
			k, err := tlsconfig.NewKeypairReloader("", memCert, memKey, time.Hour, opts...)
			if err != nil {
				return err
			}
			return k.Close()
		},
	},
	{
		name:    "NewClientTLSWithReloader",
		caFiles: []string{memRoots},
		load: func(opts ...tlsconfig.Option) error {
			_, k, err := tlsconfig.NewClientTLSWithReloader(memCert, memKey, memRoots, time.Hour, opts...)
			if err != nil {
				return err
			}
			return k.Close()
		},
	},
	{
		name:    "NewHTTPTransportWithReloader",
		caFiles: []string{memRoots},
		load: func(opts ...tlsconfig.Option) error {
			tr, err := tlsconfig.NewHTTPTransportWithReloader(memCert, memKey, memRoots, time.Hour, nil, opts...)
			if err != nil {
				return err
			}
			return tr.Close()
		},
	},
}

// Every file goes through the reader: none of them is on disk.
func TestWithFileReader(t *testing.T) {
	t.Parallel()

	for _, tc := range fileLoaders {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := memFiles(t)
			require.NoError(t, tc.load(tlsconfig.WithFileReader(files.Read)))
			assert.ElementsMatch(t, append([]string{memCert, memKey, memStaple}, tc.caFiles...), files.Names())
		})
	}
}

// An error of the reader is returned for every file, the staple included.
// Only a staple that does not exist is none.
func TestWithFileReaderError(t *testing.T) {
	t.Parallel()

	refused := errors.New("not a regular file")
	for _, tc := range fileLoaders {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, name := range append([]string{memCert, memKey, memStaple}, tc.caFiles...) {
				files := memFiles(t)
				files.Fail(name, refused)
				assert.ErrorIs(t, tc.load(tlsconfig.WithFileReader(files.Read)), refused, name)
			}
		})
	}

	files := memFiles(t)
	files.Fail(memStaple, fs.ErrPermission)
	_, err := tlsconfig.LoadX509KeyPairWithOCSP(memCert, memKey, tlsconfig.WithFileReader(files.Read))
	require.EqualError(t, err, "unable to read OCSP file mem/server.ocsp: permission denied")
}

// Without a reader the files are read from disk, and a staple that cannot be
// read is ignored as before. A nil reader is no reader.
func TestWithoutFileReader(t *testing.T) {
	t.Parallel()

	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	certFile, keyFile := writeFiles(t, cert, key)
	staple := certFile[:len(certFile)-len(filepath.Ext(certFile))] + ".ocsp"
	require.NoError(t, os.Mkdir(staple, 0o700), "reading a folder fails")

	_, err = tlsconfig.LoadX509KeyPairWithOCSP(certFile, keyFile)
	require.NoError(t, err)
	_, err = tlsconfig.LoadX509KeyPairWithOCSP(certFile, keyFile, tlsconfig.WithFileReader(nil))
	require.NoError(t, err)
}

// The reader that configloader takes is one for TLS files too.
func TestWithFileReaderOfConfigloader(t *testing.T) {
	t.Parallel()

	var reader configloader.FileReader = memFiles(t).Read
	_, err := tlsconfig.LoadX509KeyPairWithOCSP(memCert, memKey, tlsconfig.WithFileReader(reader))
	require.NoError(t, err)
}

// Each reload reads the files with the reader, and one that it refuses keeps
// the pair that was loaded before.
func TestReloadWithFileReader(t *testing.T) {
	t.Parallel()

	files := memFiles(t)
	k, err := tlsconfig.NewKeypairReloader("", memCert, memKey, time.Hour, tlsconfig.WithFileReader(files.Read))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, k.Close()) })
	first := k.Keypair()
	require.NotNil(t, first)
	files.Names()

	refused := errors.New("not a regular file")
	for _, name := range []string{memCert, memKey, memStaple} {
		files.Fail(name, refused)
		require.ErrorIs(t, k.Reload(), refused, name)
		assert.Same(t, first, k.Keypair(), "%s: the pair is kept", name)
		files.Fail(name, nil)
	}
	assert.Equal(t, uint32(1), k.LoadedCount())

	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	files.Set(memCert, cert)
	files.Set(memKey, key)
	files.Names()
	require.NoError(t, k.Reload())
	assert.Equal(t, []string{memKey, memStaple, memCert}, files.Names())
	assert.NotEqual(t, first.Certificate[0], k.Keypair().Certificate[0], "the new pair is served")
}

// The reloader keeps the options it was created with when the caller uses
// their slice for something else. Run with the race detector.
func TestReloaderKeepsOptions(t *testing.T) {
	t.Parallel()

	files, other := memFiles(t), memFiles(t)
	opts := []tlsconfig.Option{tlsconfig.WithFileReader(files.Read)}
	k, err := tlsconfig.NewKeypairReloader("", memCert, memKey, time.Hour, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, k.Close()) })
	files.Names()

	reloaded := make(chan error, 1)
	go func() { reloaded <- k.Reload() }()
	opts[0] = tlsconfig.WithFileReader(other.Read)
	require.NoError(t, <-reloaded)
	assert.Equal(t, []string{memKey, memStaple, memCert}, files.Names())
	assert.Empty(t, other.Names())
}

// A nil option is skipped.
func TestNilOption(t *testing.T) {
	t.Parallel()

	_, err := tlsconfig.LoadX509KeyPairWithOCSP(memCert, memKey, nil, tlsconfig.WithFileReader(memFiles(t).Read))
	require.NoError(t, err)
}

// The error of a reader may not name the file, as that of os.ReadFile does.
func TestFileReaderErrorNamesFile(t *testing.T) {
	t.Parallel()

	refused := errors.New("not a regular file")
	for name, want := range map[string]string{
		memCert: "unable to read certificate file " + memCert + ": not a regular file",
		memKey:  "unable to read key file " + memKey + ": not a regular file",
	} {
		files := memFiles(t)
		files.Fail(name, refused)
		_, err := tlsconfig.LoadX509KeyPairWithOCSP(memCert, memKey, tlsconfig.WithFileReader(files.Read))
		require.ErrorIs(t, err, refused)
		assert.EqualError(t, err, want)
	}

	// without a reader the error is the one of os.ReadFile
	_, err := tlsconfig.LoadX509KeyPairWithOCSP("testdata/missing.pem", "testdata/missing.key")
	assert.EqualError(t, err, "open testdata/missing.pem: no such file or directory")
}
