package authz

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/correlation"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/xlog"
	"github.com/julienschmidt/httprouter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"
)

var ctx = identity.AddToContext(context.Background(), identity.NewRequestContext(nil, "/test"))

func Test_NewConfig(t *testing.T) {
	_, err := New(&Config{Allow: []string{"/a"}})
	assert.Error(t, err, "Should fail without :")

	_, err = New(&Config{Allow: []string{"/a:"}})
	assert.Error(t, err, "Should fail without service")

	_, err = New(&Config{Allow: []string{"/a:,"}})
	assert.NoError(t, err, "Empty service will not be mapped")
}

func TestPathNode_New(t *testing.T) {
	n := newPathNode("bob")
	assert.Equal(t, "bob", n.value, "node.value should be 'bob'")

	assert.NotNil(t, n.children, "node.children shouldn't be nil")
	assert.Equal(t, 0, len(n.children), "node.children should be initialized to an empty map")

	assert.NotNil(t, n.allowedRoles, "node.allowedRoles shouldn't be nil")
	assert.Equal(t, 0, len(n.allowedRoles), "node.allowedRoles should be initialized to an empty map")
	assert.Equal(t, allowTypes(0), n.allow, "node.allow should be initialized to 0")
}

func TestPathNode_CloneNil(t *testing.T) {
	var n *pathNode
	c := n.clone()
	assert.Nil(t, c, "pathNode.clone() for a nil pathNode should return nil")
}

func TestPathNode_Clone(t *testing.T) {
	n := newPathNode("bob")
	n.children["foo"] = newPathNode("foo")
	n.children["quz"] = newPathNode("quz")
	n.allowedRoles["barry"] = true
	n.allow = allowAnyRole

	c := n.clone()
	assertPathNodesEqual(t, []string{}, c, n)
}

func assertPathNodesEqual(t *testing.T, path []string, a, b *pathNode) {
	assert.Equal(t, a.value, b.value, "[%v] pathNode.Value's don't match", path)
	assert.Equal(t, a.allow, b.allow, "[%v] pathNode.allow don't match", path)
	assert.Equal(t, a.allowedRoles, b.allowedRoles, "[%v] pathNode.allowedRoles don't match", path)
	assert.Equal(t, len(a.children), len(b.children), "[%v] children different lengths", path)

	for c, cn := range a.children {
		bc, exists := b.children[c]
		if assert.True(t, exists, "[%v] child %v missing ", path, c) {
			if bc == cn {
				assert.Fail(t, "[%v] child %v has same child instance", path, c)
			} else {
				assertPathNodesEqual(t, append(path, a.value), cn, bc)
			}
		}
	}
	for c := range b.children {
		_, exists := a.children[c]
		assert.True(t, exists, "[%v] child %v missing", path, c)
	}
}

func TestConfig_WalkTree(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)
	n1 := c.walkPath("/foo/bar", true)
	n2 := c.walkPath("/foo/bar/baz", true)
	n3 := c.walkPath("/foo/bar/bam", true)
	n4 := c.walkPath("/baz", true)
	// resulting tree should be
	// rootPath
	//    - baz
	//    - foo
	//        - bar
	//            -baz
	//            -bam
	assert.Equal(t, []string{"baz", "foo"}, childNames(c.pathRoot.children), "Root pathNode should have these children")
	assert.Equal(t, 0, len(c.pathRoot.children["baz"].children), "/baz should have no children")
	assert.Equal(t, n4, c.pathRoot.children["baz"], "node returned for /baz is different to the node returned by manually walking the tree!")

	foo := c.pathRoot.children["foo"]
	assert.Equal(t, "foo", foo.value, "node for /foo should have value 'foo'")

	bar := foo.children["bar"]
	assert.NotNil(t, bar, "node for /foo should have a child 'bar', but it doesn't exist")
	assert.Equal(t, n1, bar, "walkPath(/foo/bar) returned different node to resulting tree")

	assert.Equal(t, []string{"bam", "baz"}, childNames(bar.children),
		"/foo/bar node should have children bam, baz")

	assert.Equal(t, n2, bar.children["baz"], "/foo/bar/baz returned different node to the on in the tree")
	assert.Equal(t, n3, bar.children["bam"], "/foo/bar/bam returned different node to the one in the tree")
	assert.Equal(t, n1, c.walkPath("/foo/bar", false), "walkPath for existing path returned different node")
	assert.Equal(t, n3, c.walkPath("/foo/bar/bam", false), "walkPath for existing path returned different node")

	// should get the deepest node that exists
	alice := c.walkPath("/foo/bar/alice", false)
	assert.Equal(t, n1, alice, "walkPath(/foo/bar/alice) shoud return node for /foo/bar")
}

func checkAllowed(t *testing.T, c *Provider, path string, idn identity.Identity, expectedAllowed bool) {
	actual := c.isAllowed(ctx, path, "", "", idn)
	assert.Equal(t, expectedAllowed, actual, "isAllowed(%v, %v) returned unexpected results", path, idn.String())
}

func TestConfigYaml(t *testing.T) {
	yml := `---
allow_any:
  - /favicon.ico
  - /v1
allow_any_role:
allow:
log_allowed_any: false
log_allowed: true
log_denied: true
`
	var cfg Config
	err := yaml.Unmarshal([]byte(yml), &cfg)
	require.NoError(t, err)

	assert.True(t, cfg.LogAllowed)
	assert.True(t, cfg.LogDenied)
}

func TestConfig_Allow(t *testing.T) {
	c, err := New(&Config{
		Allow: []string{
			"/foo:bob",
			"/foo/bar:bob,alice",
			"/baz/baz:bob,baz",
		},
	})
	require.NoError(t, err)
	t.Log(c.treeAsText())

	check := func(path, role string, allowed bool) {
		idn := identity.NewIdentity(role, "test", "", nil, "", "", identity.MethodNone)
		checkAllowed(t, c, path, idn, allowed)
	}
	check("/foo", "bob", true)
	check("/foo", "alice", false)
	check("/foo", "", false)
	check("/foo/more", "bob", true)
	check("/foo/more", "alice", false)
	check("/foo/bar", "bob", true)
	check("/foo/bar", "alice", true)
	check("/foo/bar", "baz", false)
	check("/foo/bar/bananas", "bob", true)
	check("/foo/bar/bananas", "alice", true)
	check("/foo/bar/bananas", "baz", false)
	check("/who", "bob", false)
	check("/", "bob", false)
	check("/baz", "bob", false)
	check("/baz/baz", "bob", true)
	check("/baz/baz", "baz", true)
	check("/baz/baz", "alice", false)
	c, err = New(&Config{
		Allow: []string{
			"/:bob",
			"/alice:alice",
		},
	})
	require.NoError(t, err)
	check("/", "bob", true)
	check("/", "alice", false)
	check("/who", "bob", true)
	check("/who", "alice", false)
	check("/alice", "bob", false)
	check("/alice", "alice", true)
}

func TestConfig_AllowAny(t *testing.T) {
	c, err := New(&Config{
		Allow: []string{
			"/foo/alice:alice",
		},
		AllowAny: []string{
			"/foo",
			"/bar",
		},
		AllowAnyRole: []string{
			"/foo/eve",
		},
	})
	require.NoError(t, err)
	check := func(path, role string, allowed bool) {
		idn := identity.NewIdentity(role, "test", "", nil, "", "", identity.MethodNone)
		checkAllowed(t, c, path, idn, allowed)
	}
	check("/", "alice", false)
	check("/", "bob", false)
	check("/", "", false)
	check("/foo", "alice", true)
	check("/foo", "bob", true)
	check("/foo", "", true)
	check("/foo/q", "alice", true)
	check("/foo/q", "bob", true)
	check("/foo/q", "", true)
	check("/bar", "alice", true)
	check("/random", "alice", false)
	check("/foo/alice", "alice", true)
	check("/foo/alice", "bob", false)
	check("/foo/eve", "", false)
	check("/foo/eve", "bob", true)
	check("/foo/eve", "alice", true)
	check("/foo/eve", "eve", true)
	check("/foo/eve", "barry", true)
}

func TestConfig_TreeAsText(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)
	c.AllowAny("/")
	c.Allow("/foo/alice", "svc_alice", "svc_bob")
	c.Allow("/foo/eve", "svc_eve", "svc_alice")
	c.Allow("/bar", "svc_bob")
	c.AllowAnyRole("/eve/public")
	exp := "\n" +
		"  /                                [Any]\n" +
		"    bar                            [svc_bob]\n" +
		"    eve/                           \n" +
		"      public                       [Any Role]\n" +
		"    foo/                           \n" +
		"      alice                        [svc_alice,svc_bob]\n" +
		"      eve                          [svc_alice,svc_eve]\n"

	assert.Equal(t, exp, c.treeAsText())
}

func Test_AccessLogs(t *testing.T) {
	xlog.TimeNowFn = func() time.Time {
		date, _ := time.Parse("2006-01-02", "2021-04-01")
		return date
	}

	c, err := New(&Config{LogAllowed: true, LogDenied: true, LogAllowedAny: true, LogLevel: "N"})
	require.NoError(t, err)
	c.AllowAny("/")
	c.Allow("/foo/alice", "svc_alice", "svc_bob")
	c.Allow("/foo/eve", "svc_eve", "svc_alice")
	c.Allow("/bar", "svc_bob")
	c.AllowAnyRole("/eve/public")

	// check logging on isAllowed calls
	buf := bytes.NewBuffer([]byte{})
	xlog.SetFormatter(xlog.NewStringFormatter(buf))

	cid1 := correlation.ID(ctx)
	cid2 := correlation.ID(ctx)
	assert.Equal(t, cid1, cid2)

	shouldLog := func(path, service, expLog string) {
		buf.Reset()
		c.isAllowed(ctx, path, "", "", identity.NewIdentity(service, "test", "", nil, "", "", identity.MethodNone))
		result := buf.String()
		assert.Equal(t, expLog, result, "Unexpected log output for isAllowed(%q, %q)", path, service)
	}

	t.Run("logs", func(t *testing.T) {
		buf.Reset()
		shouldLog("/", "bobby", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=allowed_any path=\"/\"\n")
		shouldLog("/bob", "svc_bob", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=allowed_any path=\"/bob\"\n")
		shouldLog("/bar", "svc_bob", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=allowed path=\"/bar\" node=bar\n")
		shouldLog("/bar", "svc_eve", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=denied path=\"/bar\" node=bar\n")
		shouldLog("/foo/eve", "svc_eve", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=allowed path=\"/foo/eve\" node=eve\n")
		shouldLog("/foo/eve", "svc_bob", "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=denied path=\"/foo/eve\" node=eve\n")
	})

	t.Run("escaped slash", func(t *testing.T) {
		// one line, with the requested path and the rule that denied it
		buf.Reset()
		p := c.Clone()
		p.SetRoleMapper(roleMapper("svc_bob"))
		r := httptest.NewRequest(http.MethodGet, "/foo/alice/a%2Fb", nil).WithContext(ctx)
		require.NoError(t, p.checkAccess(r))
		assert.Equal(t, "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=allowed path=\"/foo/alice/a/b\" node=alice\n", buf.String())

		buf.Reset()
		r = httptest.NewRequest(http.MethodGet, "/foo/alice%2Fa", nil).WithContext(ctx)
		require.Error(t, p.checkAccess(r))
		assert.Equal(t, "time=2021-04-01T00:00:00Z level=N pkg=authz func=isAllowed status=denied path=\"/foo/alice/a\" node=foo\n", buf.String())
	})

	t.Run("nologs", func(t *testing.T) {
		c.cfg.LogAllowedAny = false
		c.cfg.LogAllowed = false
		c.cfg.LogDenied = false
		buf.Reset()
		c.isAllowed(ctx, "/", "", "test", identity.NewIdentity("bobby", "test", "", nil, "", "", identity.MethodNone))
		c.isAllowed(ctx, "/bob", "", "test", identity.NewIdentity("svc_bob", "test", "", nil, "", "", identity.MethodNone))
		c.isAllowed(ctx, "/bar", "", "test", identity.NewIdentity("svc_bob", "test", "", nil, "", "", identity.MethodNone))
		c.isAllowed(ctx, "/bar", "", "test", identity.NewIdentity("svc_eve", "test", "", nil, "", "", identity.MethodNone))
		c.isAllowed(ctx, "/foo/eve", "", "test", identity.NewIdentity("svc_eve", "test", "", nil, "", "", identity.MethodNone))
		c.isAllowed(ctx, "/foo/eve", "", "test", identity.NewIdentity("svc_bob", "test", "", nil, "", "", identity.MethodNone))
		assert.Empty(t, buf.Bytes())
	})
}

func TestConfig_InvalidPath(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)
	defer func() {
		e := recover()
		assert.Equal(t, "Invalid path supplied to walkPath bob", e)
	}()
	c.Allow("bob", "bob")
}

func TestConfig_Clone(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)

	c.SetGRPCRoleMapper(gRPCRoleMapper("bob"))
	c.SetRoleMapper(roleMapper("bob"))
	c.Allow("/", "bob")
	clone := c.Clone()
	c.Allow("/foo", "alice")
	require.NotNil(t, clone.requestRoleMapper, "Config.Clone() didn't clone roleMapper")
	assert.Equal(t, "bob", clone.requestRoleMapper(nil).Role(), "Config.Clone() has a roleMapper set, but it doesn't appear to be ours!")
	assert.False(t, clone.isAllowed(ctx, "/foo", "", "test", identity.NewIdentity("alise", "test", "", nil, "", "", identity.MethodNone)), "Config.Clone() returns a clone that was mutated by mutating the original instance (should be a deep copy)")
	assert.True(t, clone.isAllowed(ctx, "/foo", "", "test", identity.NewIdentity("bob", "test", "", nil, "", "", identity.MethodNone)), "Config.Clone() return a clone that's missing an Allow() from the source")
}

func TestConfig_checkAccess_defaultMapper(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)

	c.Allow("/foo", "bob")
	r, _ := http.NewRequest(http.MethodGet, "/foo", nil)
	assert.EqualError(t, c.checkAccess(r), "unauthorized: guest role not allowed")

	r, _ = http.NewRequest(http.MethodGet, "*", nil)
	assert.EqualError(t, c.checkAccess(r), "unauthorized: guest role not allowed")
}

func TestConfig_checkAccess_noTLS(t *testing.T) {
	c, err := New(&Config{})
	require.NoError(t, err)

	c.Allow("/foo", "bob")
	c.SetRoleMapper(roleMapper("bob"))
	r, _ := http.NewRequest(http.MethodGet, "/foo", nil)
	assert.NoError(t, c.checkAccess(r), "bob should be allowed access to /foo, but wasn't")

	r, _ = http.NewRequest(http.MethodGet, "/", nil)
	assert.EqualError(t, c.checkAccess(r), "forbidden: bob role not allowed", "bob shouldn't be allowed access to / but was")

	r, _ = http.NewRequest(http.MethodOptions, "/", nil)
	assert.EqualError(t, c.checkAccess(r), "forbidden: bob role not allowed", "a plain OPTIONS request is authorized like any other")

	// Preflight headers are caller-controlled and never bypass the check.
	r, _ = http.NewRequest(http.MethodOptions, "/", nil)
	r.Header.Set(header.AccessControlRequestMethod, http.MethodPost)
	r.Header.Set(header.Origin, "https://app.example.com")
	assert.EqualError(t, c.checkAccess(r), "forbidden: bob role not allowed", "a preflight-shaped OPTIONS request is authorized like any other")

	r, _ = http.NewRequest(http.MethodOptions, "/foo", nil)
	r.Header.Set(header.AccessControlRequestMethod, http.MethodPost)
	assert.NoError(t, c.checkAccess(r), "bob should be allowed OPTIONS on /foo")
}

func TestConfig_checkAccess_denied(t *testing.T) {
	t.Parallel()
	c, err := New(&Config{})
	require.NoError(t, err)
	c.Allow("/foo", "bob")

	ctx := correlation.WithID(context.Background())
	cid := correlation.ID(ctx)
	require.NotEmpty(t, cid)

	tcases := []struct {
		name    string
		role    string
		expCode string
		expHTTP int
		expRPC  codes.Code
		expMsg  string
	}{
		{name: "guest", role: identity.GuestRoleName, expCode: httperror.CodeUnauthorized, expHTTP: http.StatusUnauthorized, expRPC: codes.Unauthenticated, expMsg: "guest role not allowed"},
		{name: "empty", role: "", expCode: httperror.CodeUnauthorized, expHTTP: http.StatusUnauthorized, expRPC: codes.Unauthenticated, expMsg: "guest role not allowed"},
		{name: "authenticated", role: "alice", expCode: httperror.CodeForbidden, expHTTP: http.StatusForbidden, expRPC: codes.PermissionDenied, expMsg: "alice role not allowed"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			p := c.Clone()
			p.SetRoleMapper(roleMapper(tc.role))
			r := httptest.NewRequest(http.MethodGet, "/foo", nil).WithContext(ctx)
			err := p.checkAccess(r)
			require.Error(t, err)
			var he *httperror.Error
			require.True(t, errors.As(err, &he))
			assert.Equal(t, tc.expHTTP, he.HTTPStatus)
			assert.Equal(t, tc.expCode, he.Code)
			assert.Equal(t, tc.expRPC, he.RPCStatus)
			assert.Equal(t, cid, he.RequestID)
			assert.Equal(t, tc.expMsg, he.Message)
		})
	}
}

func TestConfig_HandlerNotValid(t *testing.T) {
	delegate := http.HandlerFunc(testHTTPHandler)
	c, err := New(&Config{})
	require.NoError(t, err)

	c.SetRoleMapper(roleMapper("bob"))
	_, err = c.NewHandler(delegate)
	assert.Equal(t, ErrNoPathsConfigured, errors.Unwrap(err), "Got wrong error when trying to create a Handler with no allowed paths")

	c.AllowAny("/")
	h, err := c.NewHandler(delegate)
	assert.NoError(t, err)
	assert.NotNil(t, h)

	c.SetRoleMapper(nil)
	_, err = c.NewHandler(delegate)
	assert.Equal(t, ErrNoRoleMapperSpecified, errors.Unwrap(err), "Got wrong error when trying to create a Handler with no RoleMapper configured")
}

func TestConfig_Handler(t *testing.T) {
	delegate := http.HandlerFunc(testHTTPHandler)
	c, err := New(&Config{})
	require.NoError(t, err)

	c.SetRoleMapper(roleMapper("bob"))
	c.AllowAny("/who")
	c.Allow("/bob", "bob")
	c.Allow("/alice", "alice")
	h, err := c.NewHandler(delegate)
	assert.NoError(t, err, "Unexpected error creating http.Handler")

	testHandler := func(path string, allowed bool) {
		r, err := http.NewRequest(http.MethodGet, path, nil)
		assert.NoError(t, err, "Unable to create http.Request")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if allowed {
			assert.Equal(t, http.StatusOK, w.Code, "Request to %v should be allowed but got HTTP StatusCode %d", path, w.Code)
		} else {
			assert.Equal(t, http.StatusForbidden, w.Code, "Request to %v shouldn't be authorized", path)

			ct := w.Header().Get("Content-Type")
			assert.Equal(t, header.ApplicationJSON, ct, "Forbidden response should have an application/json contentType")

			body := w.Body.String()
			assert.JSONEq(t, `{"code":"forbidden", "message":"bob role not allowed"}`, body)
		}
	}
	testHandler("/who", true)
	testHandler("/who?pp", true)
	testHandler("/bob", true)
	testHandler("/bob/some/more", true)
	testHandler("/alice", false)
	testHandler("/alice/more", false)
	testHandler("/somewhereElse", false)
	testHandler("/", false)
}

func TestConfig_AllowAnyExact(t *testing.T) {
	t.Parallel()
	const guest = identity.GuestRoleName

	for _, tc := range []struct {
		name    string
		cfg     Config
		role    string
		allowed []string
		denied  []string
	}{
		{
			name:    "root alone",
			cfg:     Config{AllowAnyExact: []string{"/"}},
			role:    guest,
			allowed: []string{"/"},
			denied:  []string{"/v1", "/index.html", "//"},
		},
		{
			name: "a parent keeps its children",
			cfg: Config{
				AllowAnyExact: []string{"/v1/items"},
				Allow:         []string{"/v1:bob"},
			},
			role:    "bob",
			allowed: []string{"/v1", "/v1/items", "/v1/items/1", "/v1/other"},
			denied:  []string{"/"},
		},
		{
			name: "guest under a rule for a role",
			cfg: Config{
				AllowAnyExact: []string{"/v1/items"},
				Allow:         []string{"/v1:bob"},
			},
			role:    guest,
			allowed: []string{"/v1/items"},
			denied:  []string{"/v1", "/v1/items/", "/v1/items/1", "/v1/itemsets"},
		},
		{
			name: "wins over a rule for the same path",
			cfg: Config{
				AllowAnyExact: []string{"/v1/items"},
				Allow:         []string{"/v1/items:bob"},
			},
			role:    guest,
			allowed: []string{"/v1/items"},
			denied:  []string{"/v1/items/1"},
		},
		{
			name:    "a trailing slash is another path",
			cfg:     Config{AllowAnyExact: []string{"/docs/"}},
			role:    guest,
			allowed: []string{"/docs/"},
			denied:  []string{"/docs", "/docs/a"},
		},
		{
			name: "gRPC method",
			cfg: Config{
				AllowAnyExact: []string{"/pb.Status/Version"},
				AllowAnyRole:  []string{"/pb.Status"},
			},
			role:    guest,
			allowed: []string{"/pb.Status/Version"},
			denied:  []string{"/pb.Status/Server", "/pb.Status"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.cfg.LogAllowedAny = true
			tc.cfg.LogDenied = true
			c, err := New(&tc.cfg)
			require.NoError(t, err)
			c.SetRoleMapper(roleMapper(tc.role))
			c.SetGRPCRoleMapper(gRPCRoleMapper(tc.role))
			h, err := c.NewHandler(http.HandlerFunc(testHTTPHandler))
			require.NoError(t, err)
			unary := c.NewUnaryInterceptor()

			check := func(path string, allowed bool) {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.URL.Path = path
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				assert.Equal(t, allowed, w.Code == http.StatusOK, "HTTP %s: %d", path, w.Code)

				_, err := unary(t.Context(), nil, &grpc.UnaryServerInfo{FullMethod: path},
					func(context.Context, any) (any, error) { return nil, nil })
				assert.Equal(t, allowed, err == nil, "gRPC %s: %v", path, err)
			}
			for _, path := range tc.allowed {
				check(path, true)
			}
			for _, path := range tc.denied {
				check(path, false)
			}
		})
	}
}

// http.ServeMux splits the escaped path into segments and then decodes them,
// so "/docs%2Findex" is one segment there although its decoded path is that
// of the exact rule.
func TestConfig_AllowAnyExactEscapedPath(t *testing.T) {
	t.Parallel()
	c, err := New(&Config{AllowAnyExact: []string{"/docs/index"}})
	require.NoError(t, err)
	c.SetRoleMapper(roleMapper(identity.GuestRoleName))

	mux := http.NewServeMux()
	for _, pattern := range []string{"/docs/index", "/{id}"} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(pattern))
		})
	}
	h, err := c.NewHandler(mux)
	require.NoError(t, err)

	for target, handler := range map[string]string{
		"/docs/index":          "/docs/index",
		"/docs/%69ndex":        "/docs/index", // the same segments
		"/docs/index?a=%2F":    "/docs/index",
		"/other":               "",
		"/docs%2Findex":        "",
		"/docs%2findex":        "",
		"/%64ocs%2Findex":      "",
		"/docs%2Findex/":       "",
		"/docs/index%2F":       "",
		"/docs/index%2Fsecret": "",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if handler == "" {
			assert.Equal(t, http.StatusUnauthorized, w.Code, target)
			assert.NotContains(t, w.Body.String(), "{id}", target)
			continue
		}
		assert.Equal(t, http.StatusOK, w.Code, target)
		assert.Equal(t, handler, w.Body.String(), target)
	}
}

// A request with an escaped slash has two readings: http.ServeMux takes
// "/docs%2Findex" as one segment, httprouter as "/docs/index". The rules of
// both must allow it, whatever the delegate is (formerly P-107).
func TestConfig_PrefixRulesEscapedSlash(t *testing.T) {
	t.Parallel()

	const (
		muxDocs   = "/docs/"
		muxMe     = "/me/"
		muxRest   = "/{rest...}"
		admin     = "/admin/*rest"
		public    = "/public/*rest"
		roleAdmin = "admin"
		roleAlice = "alice"
	)
	serve := func(pattern string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(pattern))
		}
	}
	mux := http.NewServeMux()
	for _, pattern := range []string{muxDocs, muxMe, muxRest} {
		mux.HandleFunc(pattern, serve(pattern))
	}
	router := httprouter.New()
	for _, pattern := range []string{admin, public} {
		router.HandlerFunc(http.MethodGet, pattern, serve(pattern))
	}

	// the paths under the root are more open than the root
	openChildren := &Config{
		Allow:        []string{"/:admin"},
		AllowAny:     []string{"/docs"},
		AllowAnyRole: []string{"/me"},
	}
	// a path under the root is less open than the root
	openRoot := &Config{
		Allow:    []string{"/admin:admin"},
		AllowAny: []string{"/"},
	}

	for _, tc := range []struct {
		cfg      *Config
		delegate http.Handler
		role     string
		target   string
		// handler is the pattern that serves the request, empty when denied
		handler string
	}{
		{openChildren, mux, identity.GuestRoleName, "/docs/index", muxDocs},
		{openChildren, mux, identity.GuestRoleName, "/docs/a%2Fb", muxDocs},
		{openChildren, mux, identity.GuestRoleName, "/docs/a%2fb/c", muxDocs},
		{openChildren, mux, identity.GuestRoleName, "/%64ocs/a%2Fb", muxDocs},
		{openChildren, mux, identity.GuestRoleName, "/docs%2Findex", ""},
		{openChildren, mux, identity.GuestRoleName, "/docs%2findex", ""},
		{openChildren, mux, identity.GuestRoleName, "/%64ocs%2Findex", ""},
		{openChildren, mux, identity.GuestRoleName, "/docs%2Fa/b", ""},
		{openChildren, mux, roleAlice, "/me/a%2Fb", muxMe},
		{openChildren, mux, roleAlice, "/me%2Fa", ""},
		{openChildren, mux, roleAdmin, "/docs%2Findex", muxRest},
		{openChildren, mux, roleAdmin, "/me%2Fa", muxRest},

		{openRoot, router, identity.GuestRoleName, "/public/a%2Fb", public},
		{openRoot, router, identity.GuestRoleName, "/public%2Fa", public},
		{openRoot, router, identity.GuestRoleName, "/admin/a%2Fb", ""},
		{openRoot, router, identity.GuestRoleName, "/admin%2Fusers", ""},
		{openRoot, router, roleAlice, "/admin%2Fusers", ""},
		{openRoot, router, roleAdmin, "/admin%2Fusers", admin},
	} {
		c, err := New(tc.cfg)
		require.NoError(t, err)
		c.SetRoleMapper(roleMapper(tc.role))
		h, err := c.NewHandler(tc.delegate)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.target, nil))
		switch {
		case tc.handler != "":
			assert.Equal(t, http.StatusOK, w.Code, "%s %s", tc.role, tc.target)
			assert.Equal(t, tc.handler, w.Body.String(), "%s %s", tc.role, tc.target)
		case tc.role == identity.GuestRoleName:
			assert.Equal(t, http.StatusUnauthorized, w.Code, "%s %s", tc.role, tc.target)
		default:
			assert.Equal(t, http.StatusForbidden, w.Code, "%s %s", tc.role, tc.target)
		}
	}
}

func Test_escapedSlashParent(t *testing.T) {
	t.Parallel()
	for target, exp := range map[string]string{
		"/":                 "",
		"/docs/index":       "",
		"/docs/%69ndex":     "",
		"/docs?a=%2F":       "",
		"/docs%252Findex":   "", // an escaped percent sign
		"/docs%2Findex":     "/",
		"/%2Fdocs":          "/",
		"/docs/a%2fb/c":     "/docs/",
		"/%64ocs/a%2Fb%2Fc": "/docs/",
		"/docs//a%2Fb":      "/docs//",
	} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		assert.Equal(t, exp, escapedSlashParent(r.URL), target)
	}
	// a server does not accept such a path
	assert.Equal(t, "/", escapedSlashParent(&url.URL{Path: "/docs", RawPath: "%2Fdocs"}))
}

func TestConfig_AllowAnyExactYAML(t *testing.T) {
	t.Parallel()
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte("allow_any_exact: [/, /favicon.ico]"), &cfg))
	assert.Equal(t, []string{"/", "/favicon.ico"}, cfg.AllowAnyExact)

	c, err := New(&cfg)
	require.NoError(t, err)
	assert.Contains(t, c.treeAsText(), "exact: / [Any]\nexact: /favicon.ico [Any]\n")

	// a clone does not follow the original
	clone := c.Clone()
	c.AllowAnyExact("/later")
	guest := identity.NewIdentity(identity.GuestRoleName, "", "", nil, "", "", identity.MethodNone)
	assert.True(t, c.isAllowed(ctx, "/later", "", "test", guest))
	assert.False(t, clone.isAllowed(ctx, "/later", "", "test", guest))
	assert.True(t, clone.isAllowed(ctx, "/", "", "test", guest))

	assert.PanicsWithValue(t, "Invalid path supplied to AllowAnyExact bob", func() { c.AllowAnyExact("bob") })
	for _, path := range []string{"", "bob"} {
		_, err = New(&Config{AllowAnyExact: []string{path}})
		require.EqualError(t, err, fmt.Sprintf("not valid Authz allow_any_exact path: %q", path))
	}
}

// A path of the configuration that does not start with a slash is an error of
// New. The methods of the Provider panic on it.
func TestNewInvalidPath(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		cfg Config
		err string
	}{
		{
			cfg: Config{AllowAny: []string{"foo"}},
			err: `not valid Authz allow_any path: "foo"`,
		},
		{
			cfg: Config{AllowAny: []string{""}},
			err: `not valid Authz allow_any path: ""`,
		},
		{
			cfg: Config{AllowAnyExact: []string{"foo"}},
			err: `not valid Authz allow_any_exact path: "foo"`,
		},
		{
			cfg: Config{AllowAnyRole: []string{"foo"}},
			err: `not valid Authz allow_any_role path: "foo"`,
		},
		{
			cfg: Config{Allow: []string{"foo:bob"}},
			err: `not valid Authz allow path: "foo"`,
		},
	}
	for _, tc := range tcases {
		t.Run(tc.err, func(t *testing.T) {
			t.Parallel()
			p, err := New(&tc.cfg)
			require.EqualError(t, err, tc.err)
			assert.Nil(t, p)
		})
	}
}

func TestConfig_Handler_Denied(t *testing.T) {
	t.Parallel()
	delegate := http.HandlerFunc(testHTTPHandler)
	c, err := New(&Config{})
	require.NoError(t, err)
	c.Allow("/bob", "bob")

	ctx := correlation.WithID(context.Background())
	cid := correlation.ID(ctx)
	require.NotEmpty(t, cid)

	serve := func(role string, r *http.Request) *httptest.ResponseRecorder {
		p := c.Clone()
		p.SetRoleMapper(roleMapper(role))
		h, err := p.NewHandler(delegate)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(ctx))
		return w
	}

	t.Run("guest_401", func(t *testing.T) {
		w := serve(identity.GuestRoleName, httptest.NewRequest(http.MethodGet, "/bob", nil))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		// The message is not wrapped twice and the request ID is a field, not text.
		assert.Equal(t, `{"code":"unauthorized","request_id":"`+cid+`","message":"guest role not allowed"}`, w.Body.String())
	})

	t.Run("role_403", func(t *testing.T) {
		w := serve("alice", httptest.NewRequest(http.MethodGet, "/bob", nil))
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, `{"code":"forbidden","request_id":"`+cid+`","message":"alice role not allowed"}`, w.Body.String())
	})

	t.Run("options_authorized", func(t *testing.T) {
		w := serve("alice", httptest.NewRequest(http.MethodOptions, "/bob", nil))
		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("preflight_authorized", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodOptions, "/bob", nil)
		r.Header.Set(header.AccessControlRequestMethod, http.MethodGet)
		r.Header.Set(header.Origin, "https://app.example.com")
		w := serve(identity.GuestRoleName, r)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, `{"code":"unauthorized","request_id":"`+cid+`","message":"guest role not allowed"}`, w.Body.String())

		w = serve("bob", r)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "Hello", w.Body.String())
	})
}

func TestNewUnaryInterceptor(t *testing.T) {
	c, err := New(&Config{
		AllowAny: []string{
			"/pb.Service/method1",
		},
		Allow: []string{
			"/pb.Service/method2:bob",
		},
	})
	require.NoError(t, err)

	unary := c.NewUnaryInterceptor()
	handler := func(ctx context.Context, req any) (any, error) {
		return nil, nil
	}

	si := &grpc.UnaryServerInfo{
		FullMethod: "/pb.Service/method1",
	}
	_, err = unary(context.Background(), nil, si, handler)
	require.NoError(t, err)

	si = &grpc.UnaryServerInfo{
		FullMethod: "/pb.Service/method2",
	}
	_, err = unary(context.Background(), nil, si, handler)
	require.Error(t, err)
	assert.Equal(t, `unauthorized: guest role not allowed`, err.Error())
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	c.SetGRPCRoleMapper(gRPCRoleMapper("alice"))
	_, err = unary(context.Background(), nil, si, handler)
	require.Error(t, err)
	assert.Equal(t, `forbidden: alice role not allowed`, err.Error())
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	c.SetGRPCRoleMapper(gRPCRoleMapper("bob"))
	_, err = unary(context.Background(), nil, si, handler)
	require.NoError(t, err)
}

func TestNewStreamServerInterceptor(t *testing.T) {
	t.Parallel()
	c, err := New(&Config{
		Allow: []string{
			"/pb.Service/stream:bob",
		},
	})
	require.NoError(t, err)

	stream := c.NewStreamServerInterceptor()
	called := false
	handler := func(srv any, ss grpc.ServerStream) error {
		called = true
		return nil
	}
	info := &grpc.StreamServerInfo{
		FullMethod: "/pb.Service/stream",
	}

	err = stream(nil, testStream{ctx: context.Background()}, info, handler)
	require.Error(t, err)
	assert.False(t, called)
	assert.Equal(t, `unauthorized: guest role not allowed`, err.Error())
	assert.Equal(t, codes.Unauthenticated, status.Code(err))

	c.SetGRPCRoleMapper(gRPCRoleMapper("alice"))
	err = stream(nil, testStream{ctx: context.Background()}, info, handler)
	require.Error(t, err)
	assert.False(t, called)
	assert.Equal(t, `forbidden: alice role not allowed`, err.Error())
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	c.SetGRPCRoleMapper(gRPCRoleMapper("bob"))
	require.NoError(t, stream(nil, testStream{ctx: context.Background()}, info, handler))
	assert.True(t, called)
}

// testStream is a grpc.ServerStream that only carries a context.
type testStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s testStream) Context() context.Context {
	return s.ctx
}

func testHTTPHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Hello"))
}

func roleMapper(role string) func(*http.Request) identity.Identity {
	return func(*http.Request) identity.Identity {
		return identity.NewIdentity(role, "test", "", nil, "", "", identity.MethodNone)
	}
}

func gRPCRoleMapper(role string) func(ctx context.Context) identity.Identity {
	return func(ctx context.Context) identity.Identity {
		return identity.NewIdentity(role, "test", "", nil, "", "", identity.MethodNone)
	}
}

func childNames(m map[string]*pathNode) []string {
	r := make([]string, 0, len(m))
	for k := range m {
		r = append(r, k)
	}
	sort.Strings(r)
	return r
}
