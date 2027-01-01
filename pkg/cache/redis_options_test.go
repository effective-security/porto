package cache_test

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memClientTLS is a client_tls whose files only the reader of memTLSFiles has.
var memClientTLS = &tlsconfig.ClientTLS{
	CertFile:      "mem/client.pem",
	KeyFile:       "mem/client-key.pem",
	TrustedCAFile: "mem/roots.pem",
}

// memTLSNames are the files that memClientTLS reads.
var memTLSNames = []string{
	"mem/client-key.pem",
	"mem/client.ocsp",
	"mem/client.pem",
	"mem/roots.pem",
}

// memTLSFiles returns a reader with the files of memClientTLS.
func memTLSFiles(t *testing.T) *testutils.Files {
	t.Helper()
	cert, key, err := testca.MakeSelfCertRSAPem(1)
	require.NoError(t, err)
	return testutils.NewFiles(map[string][]byte{
		memClientTLS.CertFile:      cert,
		memClientTLS.KeyFile:       key,
		memClientTLS.TrustedCAFile: cert,
	})
}

func TestNewRedisProviderTLSFileReader(t *testing.T) {
	t.Parallel()

	cfg := cache.RedisConfig{
		Server:    "redis://127.0.0.1:1/0",
		ClientTLS: memClientTLS,
	}
	files := memTLSFiles(t)
	p, err := cache.NewRedisProvider(cfg, "", cache.WithTLSFileReader(files.Read))
	require.NoError(t, err)
	require.NoError(t, p.Close())
	assert.Equal(t, memTLSNames, files.Names())

	refused := errors.New("not a regular file")
	files.Fail(memClientTLS.KeyFile, refused)
	_, err = cache.NewRedisProvider(cfg, "", cache.WithTLSFileReader(files.Read))
	require.ErrorIs(t, err, refused)
}

// CheckRedis refuses what NewRedisProvider refuses, with the same error, and
// no error repeats a part of the address.
func TestCheckRedis(t *testing.T) {
	t.Parallel()

	const secret = "s3cret"
	refused := errors.New("not a regular file")
	poolSize := "out of range"
	if strconv.IntSize == 32 {
		poolSize = "not valid"
	}
	tcases := []struct {
		name string
		cfg  cache.RedisConfig
		fail string
		err  string
	}{
		{
			name: "valid",
			cfg: cache.RedisConfig{
				Server:    "rediss://user:" + secret + "@127.0.0.1:1/0",
				ClientTLS: memClientTLS,
			},
		},
		{
			name: "address",
			cfg:  cache.RedisConfig{Server: "redis://user:" + secret + "/x@127.0.0.1:1/0"},
			err:  "invalid redis address: it is not a valid URL",
		},
		{
			name: "pool size that go-redis panics on",
			cfg:  cache.RedisConfig{Server: "redis://user:" + secret + "@127.0.0.1:1/0?pool_size=9223372036854775807"},
			err:  "invalid redis address: the value of the option pool_size is " + poolSize,
		},
		{
			name: "client_tls file",
			cfg: cache.RedisConfig{
				Server:    "redis://user:" + secret + "@127.0.0.1:1/0",
				ClientTLS: memClientTLS,
			},
			fail: memClientTLS.TrustedCAFile,
			err:  "client_tls: unable to read CA file mem/roots.pem: not a regular file",
		},
		{
			name: "client_tls version",
			cfg: cache.RedisConfig{
				Server:    "redis://127.0.0.1:1/0",
				ClientTLS: &tlsconfig.ClientTLS{MinVersion: "1.1"},
			},
			err: `client_tls: min_version: unsupported TLS version "1.1": use 1.2 or 1.3`,
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := memTLSFiles(t)
			if tc.fail != "" {
				files.Fail(tc.fail, refused)
			}
			checked := cache.CheckRedis(tc.cfg, cache.WithTLSFileReader(files.Read))
			p, err := cache.NewRedisProvider(tc.cfg, "", cache.WithTLSFileReader(files.Read))
			if tc.err == "" {
				require.NoError(t, checked)
				require.NoError(t, err)
				require.NoError(t, p.Close())
				return
			}
			require.EqualError(t, checked, tc.err)
			require.EqualError(t, err, tc.err)
			assert.Nil(t, p)
			assert.NotContains(t, fmt.Sprintf("%+v", checked), secret)
		})
	}
}

// A check does not build the client, which with min_idle_conns connects as
// soon as it is built.
func TestCheckRedisDoesNotConnect(t *testing.T) {
	t.Parallel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close()) })
	cfg := cache.RedisConfig{Server: "redis://" + l.Addr().String() + "/0?min_idle_conns=1"}
	accept := func(wait time.Duration) error {
		require.NoError(t, l.(*net.TCPListener).SetDeadline(time.Now().Add(wait)))
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		return conn.Close()
	}

	require.NoError(t, cache.CheckRedis(cfg))
	require.ErrorIs(t, accept(300*time.Millisecond), os.ErrDeadlineExceeded)

	p, err := cache.NewRedisProvider(cfg, "")
	require.NoError(t, err)
	require.NoError(t, accept(10*time.Second), "the provider connects, so the check above sees a client")
	require.NoError(t, p.Close())
}

// A nil option is skipped.
func TestCheckRedisNilOption(t *testing.T) {
	t.Parallel()

	require.NoError(t, cache.CheckRedis(cache.RedisConfig{Server: "redis://127.0.0.1:1/0"}, nil))
}
