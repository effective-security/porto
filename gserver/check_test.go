package gserver

import (
	"fmt"
	"net"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/restserver/authz"
	"github.com/effective-security/porto/tests/testutils"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubParser is a token parser that is never asked to parse.
type stubParser struct {
	jwt.Parser
}

// Check refuses what Start refuses, with the same error, and leaves no
// reloader. Not parallel: it counts goroutines (see lifecycle_test.go).
func TestCheckRefusesAsStart(t *testing.T) {
	requireNoReloaders(t, "a KeypairReloader from another test is still running")

	identityMap := func(change func(*roles.IdentityMap)) *roles.IdentityMap {
		m := &roles.IdentityMap{}
		change(m)
		return m
	}
	tlsInfo := func(change func(*TLSInfo)) *TLSInfo {
		info := *lifecycleTLS
		change(&info)
		return &info
	}
	http := []string{"http://127.0.0.1:0"}
	https := []string{"https://127.0.0.1:0"}

	tcases := []struct {
		name string
		cfg  Config
		err  string
	}{
		{
			name: "settings of Validate",
			cfg: Config{
				ListenURLs:        http,
				TrustedProxyCIDRs: []string{"bad"},
			},
			err: `invalid trusted proxy CIDR "bad"`,
		},
		{
			name: "malformed address",
			cfg:  Config{ListenURLs: []string{"http://127.0.0.1:bad"}},
			err:  "listen_urls[0] is not a valid URL",
		},
		{
			name: "address without a port",
			cfg:  Config{ListenURLs: []string{"http://127.0.0.1"}},
			err:  "listen_urls[0] has no valid port: the form is scheme://host:port",
		},
		{
			name: "port out of range",
			cfg:  Config{ListenURLs: []string{"http://127.0.0.1:0", "http://127.0.0.1:65536"}},
			err:  "listen_urls[1] has no valid port: the form is scheme://host:port",
		},
		{
			name: "address parsed as a path",
			cfg:  Config{ListenURLs: []string{"http:/127.0.0.1:8080"}},
			err:  "listen_urls[0] has no host: the form is scheme://host:port",
		},
		{
			name: "address parsed as opaque",
			cfg:  Config{ListenURLs: []string{"http:127.0.0.1:8080"}},
			err:  "listen_urls[0] has no host: the form is scheme://host:port",
		},
		{
			name: "https without server_tls",
			cfg:  Config{ListenURLs: https},
			err:  "TLS key/cert must be provided for listen_urls[0] with HTTPS scheme",
		},
		{
			name: "unixs without server_tls",
			cfg:  Config{ListenURLs: []string{"http://127.0.0.1:0", "unixs://localhost/check.sock"}},
			err:  "TLS key/cert must be provided for listen_urls[1] with HTTPS scheme",
		},
		{
			name: "scheme",
			cfg: Config{
				ListenURLs: []string{"https://127.0.0.1:0", "ftp://127.0.0.1:0"},
				ServerTLS:  lifecycleTLS,
			},
			err: "listen_urls[1] has an unsupported scheme: use http, https, unix or unixs",
		},
		{
			name: "certificate file",
			cfg: Config{
				ListenURLs: https,
				ServerTLS:  tlsInfo(func(i *TLSInfo) { i.CertFile = "testdata/missing.pem" }),
			},
			err: "open testdata/missing.pem: no such file or directory",
		},
		{
			name: "minimum version",
			cfg: Config{
				ListenURLs: https,
				ServerTLS:  tlsInfo(func(i *TLSInfo) { i.MinVersion = "1.1" }),
			},
			err: `server_tls: min_version: unsupported TLS version "1.1": use 1.2 or 1.3`,
		},
		{
			name: "cipher suite",
			cfg: Config{
				ListenURLs: https,
				ServerTLS:  tlsInfo(func(i *TLSInfo) { i.CipherSuites = []string{"unknown"} }),
			},
			err: `unexpected TLS cipher suite "unknown"`,
		},
		{
			name: "identity map",
			cfg: Config{
				ListenURLs: http,
				IdentityMap: identityMap(func(m *roles.IdentityMap) {
					m.JWT.Enabled = true
					m.Cookies.Auth = "auth"
				}),
			},
			err: "unable to create roles AuthZ: cookies: csrf is required when auth is set",
		},
		{
			name: "authz rule",
			cfg: Config{
				ListenURLs: http,
				Authz:      &authz.Config{Allow: []string{"no-roles"}},
			},
			err: `not valid Authz allow configuration: "no-roles"`,
		},
		{
			name: "authz path",
			cfg: Config{
				ListenURLs: http,
				Authz:      &authz.Config{AllowAny: []string{"no-slash"}},
			},
			err: `not valid Authz allow_any path: "no-slash"`,
		},
		{
			name: "address and path of Authz",
			cfg: Config{
				ListenURLs: []string{"http://127.0.0.1"},
				Authz:      &authz.Config{AllowAny: []string{"no-slash"}},
			},
			err: "listen_urls[0] has no valid port: the form is scheme://host:port",
		},
		{
			name: "socket without a path",
			cfg:  Config{ListenURLs: []string{"unix://"}},
			err:  "listen_urls[0] has no socket path: the form is unix:///path",
		},
		{
			name: "socket parsed as opaque",
			cfg:  Config{ListenURLs: []string{"unix:check.sock"}},
			err:  "listen_urls[0] has no socket path: the form is unix:///path",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			checked := Check(&tc.cfg, stubParser{})
			assert.Zero(t, reloaderGoroutines(), "Check must not start a reloader")

			container := discoveryContainer(t)
			require.NoError(t, container.Provide(func() jwt.Parser { return stubParser{} }))
			srv, err := Start("check", &tc.cfg, container, nil)
			assert.Nil(t, srv)
			require.ErrorContains(t, err, tc.err)
			require.EqualError(t, checked, err.Error())
			requireNoReloaders(t, "Start must stop the reloader")
		})
	}
}

// A check of a config that starts leaves no listener and no goroutine: the
// address is in use, which a check that listens would refuse.
func TestCheckLeavesNothing(t *testing.T) {
	requireNoReloaders(t, "a KeypairReloader from another test is still running")
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, busy.Close()) })

	cfg := &Config{
		ListenURLs: []string{"https://" + busy.Addr().String()},
		ServerTLS:  memTLS,
		IdentityMap: &roles.IdentityMap{
			JWT: roles.JWTIdentityMap{Enabled: true},
		},
		Authz: &authz.Config{AllowAny: []string{"/"}},
	}
	files := memTLSFiles(t)
	before := serveGoroutines()
	require.NoError(t, Check(cfg, stubParser{}, WithTLSFileReader(files.Read)))
	assert.Equal(t, memTLSNames, files.Names(), "the files are read with the reader")
	assert.Zero(t, reloaderGoroutines())
	assert.Equal(t, before, serveGoroutines())

	refused := errors.New("not a regular file")
	files.Fail(memTLS.KeyFile, refused)
	require.ErrorIs(t, Check(cfg, stubParser{}, WithTLSFileReader(files.Read)), refused)

	// the address is free for a server that starts after its check
	cfg.ListenURLs = []string{"https://" + testutils.CreateBindAddr("127.0.0.1")}
	cfg.ServerTLS = lifecycleTLS
	require.NoError(t, Check(cfg, stubParser{}))
	container := discoveryContainer(t)
	require.NoError(t, container.Provide(func() jwt.Parser { return stubParser{} }))
	srv, err := Start("check", cfg, container, nil)
	require.NoError(t, err)
	requireClosesPromptly(t, srv)
}

// An error for an address has no credentials and no query of it.
func TestCheckAddressWithoutSecrets(t *testing.T) {
	t.Parallel()

	const secret = "s3cret"
	for _, tc := range []struct {
		url string
		err string
	}{
		{
			url: "http://user:" + secret + "@127.0.0.1:65536/?key=" + secret,
			err: "listen_urls[0] has no valid port: the form is scheme://host:port",
		},
		{
			// a password with a slash is parsed as the port and the path
			url: "http://user:70000/" + secret + "@127.0.0.1:8080",
			err: "listen_urls[0] has no valid port: the form is scheme://host:port",
		},
		{
			// the same for a Unix socket
			url: "unixs://user:1234/" + secret + "@localhost/check.sock",
			err: "TLS key/cert must be provided for listen_urls[0] with HTTPS scheme",
		},
		{
			url: "http://user:" + secret + "@127.0.0.1:bad?key=" + secret,
			err: "listen_urls[0] is not a valid URL",
		},
		{
			url: "https://user:" + secret + "@127.0.0.1:0?key=" + secret,
			err: "TLS key/cert must be provided for listen_urls[0] with HTTPS scheme",
		},
	} {
		err := Check(&Config{ListenURLs: []string{tc.url}}, nil)
		require.EqualError(t, err, tc.err)
		assert.NotContains(t, fmt.Sprintf("%+v", err), secret)
	}
}

// An entry that only looks empty does not listen on every interface.
func TestCheckEmptyAddress(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"", "  ", "http:", "http:/", "https:/", "http:?a=//",
		"http://127.0.0.1:8080@", "http://127.0.0.1:8080@/", "http://?127.0.0.1:8080", "http://#127.0.0.1:8080", "http:///"} {
		err := Check(&Config{ListenURLs: []string{address}}, nil)
		assert.EqualError(t, err, "listen_urls[0] has no host: the form is scheme://host:port", "address %q", address)
	}
}

// A nil option is skipped, by the check and by the start.
func TestNilOption(t *testing.T) {
	t.Parallel()

	cfg := &Config{ListenURLs: []string{"http://127.0.0.1:0"}}
	require.NoError(t, Check(cfg, nil, nil))
	srv, err := Start("check", cfg, discoveryContainer(t), nil, nil)
	require.NoError(t, err)
	srv.Close()
}

// A missing configuration is an error of the check and of the start.
func TestCheckNilConfig(t *testing.T) {
	t.Parallel()

	require.EqualError(t, Check(nil, nil), "server configuration is missing")
	srv, err := Start("check", nil, discoveryContainer(t), nil)
	require.EqualError(t, err, "server configuration is missing")
	assert.Nil(t, srv)
}

// An address that lets the system choose the port, and one of a Unix socket,
// have no port to check.
func TestCheckAddressWithoutPortNumber(t *testing.T) {
	t.Parallel()

	require.NoError(t, Check(&Config{ListenURLs: []string{
		"http://",
		"http://:0",
		"http://127.0.0.1:",
		"http://[::1]:0",
		"http://localhost:65535",
		"unix://localhost/check.sock",
	}}, nil))
}

// The parser is needed for an identity map with a token method only.
func TestCheckTokenParser(t *testing.T) {
	t.Parallel()

	cfg := &Config{ListenURLs: []string{"http://127.0.0.1:0"}}
	require.NoError(t, Check(cfg, nil))

	cfg.IdentityMap = &roles.IdentityMap{
		DPoP: roles.JWTIdentityMap{Enabled: true},
	}
	require.EqualError(t, Check(cfg, nil), "unable to create roles AuthZ: dpop: JWT parser is required")
	require.NoError(t, Check(cfg, stubParser{}))
}
