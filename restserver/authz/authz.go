package authz

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/restserver/telemetry"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/porto/xhttp/marshal"
	"github.com/effective-security/xlog"
	"github.com/jinzhu/copier"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/porto/restserver", "authz")

// msgRoleNotAllowed formats the denial message with the caller's role.
const msgRoleNotAllowed = "%s role not allowed"

// escapedSlash is a slash inside a path segment, in upper case.
const escapedSlash = "%2F"

var (
	// ErrNoRoleMapperSpecified can't call NewHandler before you've set the RoleMapper function
	ErrNoRoleMapperSpecified = errors.New("you must have a RoleMapper set to be able to create a http.Handler")
	// ErrNoPathsConfigured is returned by NewHandler if you call NewHandler, but haven't configured any paths to be accessible
	ErrNoPathsConfigured = errors.New("you must have at least one path before being able to create a http.Handler")
)

// HTTPAuthz is the HTTP-facing authorization contract consumed by
// restserver.HTTPServer.WithAuthz. *Provider implements it.
type HTTPAuthz interface {
	// SetRoleMapper configures the function that maps an HTTP request to the
	// identity whose Role() is authorized. The default reads identity.FromRequest.
	SetRoleMapper(func(*http.Request) identity.Identity)
	// NewHandler returns a http.Handler that enforces the current authorization configuration
	// The handler has its own copy of the configuration changes to the Provider after calling
	// NewHandler won't affect previously created Handlers.
	// The returned handler will extract the role and verify that the role has access to the
	// URI being request, and either return an error, or pass the request on to the supplied
	// delegate handler
	NewHandler(delegate http.Handler) (http.Handler, error)
}

// GRPCAuthz is the gRPC-facing authorization contract. *Provider implements
// it; the full method name (e.g. "/pkg.Service/Method") is matched against
// the path tree exactly like an HTTP path.
type GRPCAuthz interface {
	// SetGRPCRoleMapper configures the function that maps a gRPC request
	// context to the identity whose Role() is authorized. The default reads
	// identity.FromContext.
	SetGRPCRoleMapper(m func(ctx context.Context) identity.Identity)
	// NewUnaryInterceptor returns grpc.UnaryServerInterceptor that enforces the current
	// authorization configuration.
	// The returned interceptor will extract the role and verify that the role has access to the
	// URI being request, and either return an error, or pass the request on to the supplied
	// delegate handler
	NewUnaryInterceptor() grpc.UnaryServerInterceptor
}

// Config is the declarative authorization configuration consumed by New.
// It is typically loaded from YAML/JSON; see the package documentation for
// the field names. Paths must start with "/".
type Config struct {
	// Allow will allow the specified roles access to this path and its children, in format: ${path}:${role},${role}
	Allow []string `json:"allow" yaml:"allow"`

	// AllowAny will allow any request access to this path and its children
	AllowAny []string `json:"allow_any" yaml:"allow_any"`

	// AllowAnyExact will allow any request access to exactly this path, and
	// not to its children, such as "/" for an index page. The path is
	// compared as it is, so "/docs" does not cover "/docs/", nor does
	// "/docs/a" cover a request for "/docs%2Fa". It takes
	// precedence over the other lists for that path, and changes nothing for
	// the paths under it.
	AllowAnyExact []string `json:"allow_any_exact,omitempty" yaml:"allow_any_exact,omitempty"`

	// AllowAnyRole will allow any authenticated request that include a non empty role
	AllowAnyRole []string `json:"allow_any_role" yaml:"allow_any_role"`

	// LogAllowedAny specifies to log allowed access to nodes in AllowAny list
	LogAllowedAny bool `json:"log_allowed_any" yaml:"log_allowed_any"`

	// LogAllowed specifies to log allowed access
	LogAllowed bool `json:"log_allowed" yaml:"log_allowed"`

	// LogDenied specifies to log denied access
	LogDenied bool `json:"log_denied" yaml:"log_denied"`

	// LogLevel specifies the log level to use for logging.
	// If not specified, the DEBUG log level will be set.
	LogLevel string `json:"log_level" yaml:"log_level"`

	// SkipLogPaths if set, specifies a list of paths to not log.
	// this can be used for /v1/status/node or /metrics
	SkipLogPaths []telemetry.LoggerSkipPath `json:"logger_skip_paths,omitempty" yaml:"logger_skip_paths,omitempty"`
}

// Provider holds the path/role tree and the role mappers, and implements
// HTTPAuthz and GRPCAuthz. Build it with New (or configure a zero value via
// Allow/AllowAny/AllowAnyRole, but note that isAllowed dereferences cfg, so
// a Provider created without New must not be used for checks). Mutating
// calls (Allow*, Set*Mapper) are not synchronised and must complete before
// the handlers/interceptors serve traffic.
type Provider struct {
	requestRoleMapper func(*http.Request) identity.Identity
	grpcRoleMapper    func(context.Context) identity.Identity
	pathRoot          *pathNode
	// exact holds the paths of AllowAnyExact, which are not in the tree: a
	// node there would take the children away from the rule of its parent
	exact map[string]struct{}
	cfg   *Config
}

type allowTypes int8

const (
	allowAny allowTypes = 1 << iota
	allowAnyRole
)

// the auth info is stored in a tree based on the path segments
// the deepest node that matches the request is used to validate the request
// e.g. if /v1/foo is allowed access by sales and
//
//	/v1/bar is allowed access by baristas
//
// the tree is
// ""
//   - "v1"
//   - "foo"	allow sales
//   - "bar" allow baristas
type pathNode struct {
	value        string
	children     map[string]*pathNode
	allowedRoles map[string]bool
	allow        allowTypes
}

var defaultRoleMapper = func(r *http.Request) identity.Identity {
	return identity.FromRequest(r).Identity()
}

var defaultGrpcRoleMapper = func(ctx context.Context) identity.Identity {
	return identity.FromContext(ctx).Identity()
}

// New builds a Provider from cfg with the default role mappers. Each
// Config.Allow entry must be "${path}:${role}[,${role}...]", otherwise an
// error is returned, as it is for a path that does not start with "/". cfg
// must not be nil.
func New(cfg *Config) (*Provider, error) {
	az := &Provider{
		cfg:               cfg,
		requestRoleMapper: defaultRoleMapper,
		grpcRoleMapper:    defaultGrpcRoleMapper,
	}

	for _, s := range cfg.AllowAny {
		if !validPath(s) {
			return nil, errors.Errorf("not valid Authz allow_any path: %q", s)
		}
		az.AllowAny(s)
		logger.KV(xlog.NOTICE, "AllowAny", s)
	}

	for _, s := range cfg.AllowAnyExact {
		if !validPath(s) {
			return nil, errors.Errorf("not valid Authz allow_any_exact path: %q", s)
		}
		az.AllowAnyExact(s)
		logger.KV(xlog.NOTICE, "AllowAnyExact", s)
	}

	for _, s := range cfg.AllowAnyRole {
		if !validPath(s) {
			return nil, errors.Errorf("not valid Authz allow_any_role path: %q", s)
		}
		az.AllowAnyRole(s)
		logger.KV(xlog.NOTICE, "AllowAnyRole", s)
	}

	for _, s := range cfg.Allow {
		parts := strings.Split(s, ":")
		if len(parts) != 2 || len(parts[0]) == 0 || len(parts[1]) == 0 {
			return nil, errors.Errorf("not valid Authz allow configuration: %q", s)
		}
		if !validPath(parts[0]) {
			return nil, errors.Errorf("not valid Authz allow path: %q", parts[0])
		}
		logger.KV(xlog.NOTICE, "allow", parts[0], "role", parts[1])
		roles := strings.Split(parts[1], ",")
		az.Allow(parts[0], roles...)
	}

	return az, nil
}

// validPath reports whether a rule can have the path: the methods that add a
// rule panic on another one.
func validPath(path string) bool {
	return strings.HasPrefix(path, "/")
}

// treeAtText will return a string of the current configured tree in
// human readable text format.
func (c *Provider) treeAsText() string {
	o := bytes.NewBuffer(make([]byte, 0, 256))
	_, _ = io.WriteString(o, "\n")
	for _, path := range slices.Sorted(maps.Keys(c.exact)) {
		fmt.Fprintf(o, "exact: %s [Any]\n", path)
	}
	roles := func(o io.Writer, n *pathNode) {
		if n.allowAny() {
			_, _ = io.WriteString(o, "[Any]")
			return
		}
		if (n.allow & allowAnyRole) != 0 {
			_, _ = io.WriteString(o, "[Any Role]")
			return
		}
		if len(n.allowedRoles) == 0 {
			return
		}
		fmt.Fprintf(o, "[%s]", strings.Join(n.allowedRoleKeys(), ","))
	}
	var visitNode func(int, *pathNode)
	visitNode = func(depth int, n *pathNode) {
		pad := strings.Repeat(" ", depth*2)
		slash := ""
		if len(n.children) > 0 {
			slash = "/"
		}
		rolePad := strings.Repeat(" ", max(1, 32-len(pad)-len(slash)-len(n.value)))
		fmt.Fprintf(o, "%s  %s%s %s", pad, n.value, slash, rolePad)
		roles(o, n)
		fmt.Fprintln(o)
		for _, ck := range n.childKeys() {
			visitNode(depth+1, n.children[ck])
		}
	}
	visitNode(0, c.pathRoot)
	return o.String()
}

// newPathNode returns a newly created pathNode initialized with the supplied path segment
func newPathNode(pathItem string) *pathNode {
	return &pathNode{
		value:        pathItem,
		children:     make(map[string]*pathNode),
		allowedRoles: make(map[string]bool),
	}
}

// childKeys returns a slice containing the child key names sorted alpabetically
func (n *pathNode) childKeys() []string {
	r := make([]string, 0, len(n.children))
	for k := range n.children {
		r = append(r, k)
	}
	sort.Strings(r)
	return r
}

// allowedRoleKeys return a slice containing the allowed role name sorted alphabetically
func (n *pathNode) allowedRoleKeys() []string {
	r := make([]string, 0, len(n.allowedRoles))
	for k := range n.allowedRoles {
		r = append(r, k)
	}
	sort.Strings(r)
	return r
}

// clone returns a deep copy of this pathNode
func (n *pathNode) clone() *pathNode {
	if n == nil {
		return nil
	}
	c := newPathNode(n.value)
	c.allow = n.allow
	for k, v := range n.children {
		c.children[k] = v.clone()
	}
	for k := range n.allowedRoles {
		c.allowedRoles[k] = true
	}
	return c
}

func (n *pathNode) allowAny() bool {
	return (n.allow & allowAny) != 0
}

func (n *pathNode) allowRole(r string) bool {
	if r == "" || r == identity.GuestRoleName {
		return false
	}
	return ((n.allow & allowAnyRole) != 0) || n.allowedRoles[r]
}

// Clone returns a deep copy of this Provider (tree, mappers and config), so
// later mutations of the original do not affect the copy.
func (c *Provider) Clone() *Provider {
	p := &Provider{
		requestRoleMapper: c.requestRoleMapper,
		grpcRoleMapper:    c.grpcRoleMapper,
		pathRoot:          c.pathRoot.clone(),
		exact:             maps.Clone(c.exact),
		cfg:               &Config{},
	}

	_ = copier.Copy(p.cfg, c.cfg)

	return p
}

// SetRoleMapper configures the function that maps an HTTP request to the
// identity whose Role() is authorized. Setting it to nil makes NewHandler
// fail with ErrNoRoleMapperSpecified.
func (c *Provider) SetRoleMapper(m func(r *http.Request) identity.Identity) {
	c.requestRoleMapper = m
}

// SetGRPCRoleMapper configures the function that maps a gRPC context to the
// identity whose Role() is authorized by the interceptors.
func (c *Provider) SetGRPCRoleMapper(m func(ctx context.Context) identity.Identity) {
	c.grpcRoleMapper = m
}

// AllowAny allows any request, including unauthenticated guests, access to
// this path and its children [unless a specific Allow/AllowAny is called for
// a child path]. It replaces any AllowAnyRole flag on the node; roles added
// with Allow are kept but ignored while AllowAny is set. Panics if path does
// not start with "/".
func (c *Provider) AllowAny(path string) {
	c.walkPath(path, true).allow = allowAny
}

// AllowAnyExact allows any request, including unauthenticated guests, access
// to exactly this path. It takes precedence over the rules of the path and of
// its parents, and changes nothing for the paths under it. An HTTP request
// matches when it has the same path segments: an escaped slash is part of a
// segment, so "/a%2Fb" is not "/a/b". Panics if path does not start with "/".
func (c *Provider) AllowAnyExact(path string) {
	if !validPath(path) {
		panic(fmt.Sprintf("Invalid path supplied to AllowAnyExact %v", path))
	}
	// the root of the tree denies what no rule allows
	c.walkPath("/", true)
	if c.exact == nil {
		c.exact = make(map[string]struct{})
	}
	c.exact[path] = struct{}{}
}

// AllowAnyRole allows any request whose role is non-empty and not the guest
// role access to this path and its children [unless a specific
// Allow/AllowAny is called for a child path]. Panics if path does not start
// with "/".
func (c *Provider) AllowAnyRole(path string) {
	c.walkPath(path, true).allow |= allowAnyRole
}

// Allow allows the specified roles access to this path and its children
// [unless a specific Allow/AllowAny is called for a child path]. Multiple
// calls to Allow for the same path are cumulative; empty role names are
// ignored. Panics if path does not start with "/".
func (c *Provider) Allow(path string, roles ...string) {
	node := c.walkPath(path, true)
	for _, role := range roles {
		if role == "" {
			continue
		}
		node.allowedRoles[role] = true
	}
}

// walkPath does the work of converting a URI path into a tree of pathNodes
// if create is true, all nodes required to create a tree equaling the supplied
// path will be created if needed.
// if create is false, the deepest node matching the supplied path is returned.
//
// walkPath is safe for concurrent use only if create is false, and it has previously
// been called with create=true
func (c *Provider) walkPath(path string, create bool) *pathNode {
	if !validPath(path) {
		panic(fmt.Sprintf("Invalid path supplied to walkPath %v", path))
	}
	if c.pathRoot == nil {
		c.pathRoot = newPathNode("")
	}
	pathLen := len(path)
	pathPos := 1
	currentNode := c.pathRoot
	for pathPos < pathLen {
		segEnd := pathPos
		for segEnd < pathLen && path[segEnd] != '/' {
			segEnd++
		}
		pathSegment := path[pathPos:segEnd]
		childNode := currentNode.children[pathSegment]
		if childNode == nil && !create {
			return currentNode
		}
		if childNode == nil {
			childNode = newPathNode(pathSegment)
			currentNode.children[pathSegment] = childNode
		}
		currentNode = childNode
		pathPos = segEnd + 1
	}
	return currentNode
}

// escapedSlashParent returns the decoded path up to the first segment that
// contains an escaped slash, or an empty string when there is none:
// "/docs/" for "/docs/a%2Fb/c". No rule can name a segment with a slash, so
// the rule of the parent decides for a router that splits the escaped path,
// as http.ServeMux does.
func escapedSlashParent(u *url.URL) string {
	before, _, found := strings.Cut(strings.ToUpper(u.EscapedPath()), escapedSlash)
	if !found {
		return ""
	}
	// up to there, every slash of the decoded path is a separator
	n := strings.Count(before, "/")
	parent := strings.Join(strings.SplitAfterN(u.Path, "/", n+1)[:n], "")
	return cmp.Or(parent, "/")
}

// isAllowed returns true if access to 'path' is allowed for the specified
// role. 'parent' is empty unless the path was decoded from one with an
// escaped slash, see escapedSlashParent. Such a path has two readings, and
// which one selects the handler depends on the router, so the rules of both
// must allow it. An exact rule names whole segments and does not apply to it.
func (c *Provider) isAllowed(ctx context.Context, path, parent, userAgent string, idn identity.Identity) bool {
	role := idn.Role()

	if len(path) == 0 || path[0] != '/' {
		if c.cfg.LogDenied {
			logger.ContextKV(ctx, xlog.NOTICE,
				"status", "denied",
				"invalid_path", path)
		}
		return false
	}

	node := c.walkPath(path, false)
	_, exact := c.exact[path]
	if parent != "" {
		exact = false
		if n := c.walkPath(parent, false); !n.allowAny() && !n.allowRole(role) {
			node = n
		}
	}
	allowAny := exact || node.allowAny()
	allowRole := false

	if !allowAny {
		allowRole = node.allowRole(role)
	}
	res := allowAny || allowRole

	if !telemetry.ShouldSkip(c.cfg.SkipLogPaths, path, userAgent) {
		logLevel := xlog.DEBUG
		if c.cfg.LogLevel != "" {
			logLevel, _ = xlog.ParseLevel(c.cfg.LogLevel)
		}
		if res {
			if allowRole && c.cfg.LogAllowed {
				logger.ContextKV(ctx, logLevel, "status", "allowed",
					"path", path,
					"node", node.value)
			} else if c.cfg.LogAllowedAny {
				logger.ContextKV(ctx, logLevel, "status", "allowed_any",
					"path", path,
					"node", node.value)
			}
		} else if c.cfg.LogDenied {
			logger.ContextKV(ctx, logLevel, "status", "denied",
				"path", path,
				"node", node.value)
		}
	}
	return res
}

// denied returns the error for a caller whose role is not allowed: 401
// unauthorized (codes.Unauthenticated) for an unauthenticated caller, whose
// role is empty or guest, so it knows credentials are required; 403
// forbidden (codes.PermissionDenied) for an authenticated role, so it knows
// that re-authenticating will not help. An empty role is reported as guest.
// The error carries the correlation ID of ctx.
func denied(ctx context.Context, role string) *httperror.Error {
	if role == "" || role == identity.GuestRoleName {
		return httperror.Unauthorized(msgRoleNotAllowed, identity.GuestRoleName).WithContext(ctx)
	}
	return httperror.Forbidden(msgRoleNotAllowed, role).WithContext(ctx)
}

// checkAccess ensures that access to the supplied http.request is allowed.
// Every method, including OPTIONS, is checked: a CORS preflight must be
// answered by a CORS middleware placed outside this handler (restserver and
// gserver do so), because the preflight headers are caller-controlled and
// cannot justify skipping authorization.
func (c *Provider) checkAccess(r *http.Request) error {
	idn := c.requestRoleMapper(r)
	ctx := r.Context()
	if !c.isAllowed(ctx, r.URL.Path, escapedSlashParent(r.URL), r.UserAgent(), idn) {
		return denied(ctx, idn.Role())
	}

	return nil
}

// NewHandler returns a http.Handler that enforces the current authorization
// configuration. The handler works on a Clone of the Provider, so changes to
// the Provider after calling NewHandler do not affect previously created
// handlers. The handler maps the request to an identity via the role mapper,
// checks r.URL.Path against the tree and either writes a JSON denial (401
// unauthorized for a guest or empty role, 403 forbidden for any other role)
// or passes the request to delegate. A path with an escaped slash must be
// allowed both decoded and by the segments it was sent with, because the
// delegate may route on either. OPTIONS requests, including CORS
// preflights, are authorized like any other method; a CORS middleware that
// answers preflights must run before this handler. It returns
// ErrNoRoleMapperSpecified or ErrNoPathsConfigured when the Provider is not
// usable.
func (c *Provider) NewHandler(delegate http.Handler) (http.Handler, error) {
	if c.requestRoleMapper == nil {
		return nil, errors.WithStack(ErrNoRoleMapperSpecified)
	}
	if c.pathRoot == nil {
		return nil, errors.WithStack(ErrNoPathsConfigured)
	}
	h := &authHandler{
		delegate: delegate,
		config:   c.Clone(),
	}
	logger.KV(xlog.DEBUG, "config", h.config.treeAsText())
	return h, nil
}

type authHandler struct {
	delegate http.Handler
	config   *Provider
}

func (a *authHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	err := a.config.checkAccess(r)
	if err == nil {
		a.delegate.ServeHTTP(w, r)
	} else {
		marshal.WriteJSON(w, r, err)
	}
}

// NewUnaryInterceptor returns a grpc.UnaryServerInterceptor that checks the
// identity from the gRPC role mapper against info.FullMethod and fails with
// httperror.Unauthorized (codes.Unauthenticated) for a guest or empty role
// and httperror.Forbidden (codes.PermissionDenied) for any other role when
// denied. Unlike NewHandler it uses the live Provider, not a clone, and does
// not require a configured tree (an empty tree denies everything).
func (c *Provider) NewUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		idn := c.grpcRoleMapper(ctx)
		userAgent := headerFromContext(ctx, "user-agent")
		if !c.isAllowed(ctx, info.FullMethod, "", userAgent, idn) {
			return nil, denied(ctx, idn.Role())
		}

		return handler(ctx, req)
	}
}

// NewStreamServerInterceptor returns the streaming counterpart of
// NewUnaryInterceptor, checking access once when the stream is opened.
func (c *Provider) NewStreamServerInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		idn := c.grpcRoleMapper(ctx)
		userAgent := headerFromContext(ctx, "user-agent")
		if !c.isAllowed(ctx, info.FullMethod, "", userAgent, idn) {
			return denied(ctx, idn.Role())
		}

		return handler(srv, ss)
	}
}

func headerFromContext(ctx context.Context, name string) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if ok {
		vals := md.Get(name)
		if len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}
