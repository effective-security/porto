package identity

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/effective-security/porto/xhttp/correlation"
	"github.com/effective-security/x/netutil"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_extractIdentityFromRequest(t *testing.T) {
	r, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)

	t.Run("when IP is not set", func(t *testing.T) {
		idn, _ := GuestIdentityMapper(r)
		assert.Equal(t, "unknown:guest", idn.String())
	})

	t.Run("when IP is set", func(t *testing.T) {
		r.RemoteAddr = "10.0.1.2:443"

		idn, _ := GuestIdentityMapper(r)
		assert.Equal(t, "unknown:guest", idn.String())
	})

	t.Run("when TLS is set and defaultExtractor", func(t *testing.T) {
		r.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{
				{
					Subject: pkix.Name{
						CommonName:   "test",
						Organization: []string{"org"},
					},
				},
			},
		}

		idn, _ := GuestIdentityMapper(r)
		assert.Equal(t, "test:guest", idn.String())
	})
}

func Test_WithTestIdentityDirect(t *testing.T) {
	r, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)

	r = WithTestIdentity(r, NewIdentity("role1", "name1", "org1", nil, "", "", MethodNone))
	// the local IP is the client IP, before and after FromRequest, which
	// must not replace it with the request's (empty) peer
	localIP, _ := netutil.GetLocalIP()
	localAddr, _ := netip.ParseAddr(localIP)
	stored := FromContext(r.Context())
	assert.Equal(t, localAddr, stored.ClientAddr())
	assert.Equal(t, IPString(localAddr), stored.ClientIP())

	ctx := FromRequest(r)
	assert.Same(t, stored, ctx)
	assert.Equal(t, localAddr, ctx.ClientAddr())
	assert.Equal(t, IPString(localAddr), ctx.ClientIP())

	assert.Equal(t, "org1/name1:role1", ctx.Identity().String())
	assert.Empty(t, correlation.ID(r.Context()))
}

func Test_NewIdentityWithClaims(t *testing.T) {
	r, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)

	u := jwt.MapClaims{
		"email":  "denis@ekspand.com",
		"tenant": "org",
	}
	r = WithTestIdentity(r, NewIdentity("role1", "name1", "", u, "", "", MethodNone))
	ctx := FromRequest(r)
	assert.Equal(t, "name1:role1", ctx.Identity().String())
	claims := ctx.Identity().Claims()
	assert.Equal(t, "denis@ekspand.com", claims.String("email"))
	assert.Equal(t, "org", claims["tenant"])
}

func Test_WithTestIdentityServeHTTP(t *testing.T) {
	d := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := FromRequest(r)
		idn := caller.Identity()
		assert.Equal(t, "denis@ekspand.com", idn.Claims().String("email"))
		assert.Equal(t, "org/name2:role1", idn.String())
	})
	rw := httptest.NewRecorder()
	handler := NewContextHandler(d, nil)
	r, _ := http.NewRequest("GET", "/test", nil)
	u := jwt.MapClaims{
		"email":  "denis@ekspand.com",
		"tenant": "org",
	}
	r = WithTestIdentity(r, NewIdentity("role1", "name2", "org", u, "", "", MethodNone))
	handler.ServeHTTP(rw, r)
}

func Test_IdentityString(t *testing.T) {
	assert.Equal(t, "org/name2:role1", NewIdentity("role1", "name2", "org", nil, "", "", MethodNone).String())
	assert.Equal(t, "name2:role1", NewIdentity("role1", "name2", "", nil, "", "", MethodNone).String())
	assert.Equal(t, "test", NewIdentity("test", "test", "", nil, "", "", MethodNone).String())
	assert.Equal(t, "unknown:test", NewIdentity("test", "", "", nil, "", "", MethodNone).String())
}

func TestAuthMethodString(t *testing.T) {
	assert.Equal(t, "None", MethodNone.String())
	assert.Equal(t, "Certificate", MethodCertificate.String())
	assert.Equal(t, "AWS", MethodAWS.String())
	assert.Equal(t, "DPoP", MethodDPoP.String())
	assert.Equal(t, "JWT", MethodJWT.String())
	assert.Equal(t, "JWTCookie", MethodJWTCookie.String())
	assert.Equal(t, "None", AuthMethod(99).String())
}

func TestNewIdentityAuthType(t *testing.T) {
	id := NewIdentity("r", "s", "t", nil, "at", "Bearer", MethodJWT)
	assert.Equal(t, MethodJWT, id.AuthMethod())
}
