package gserver

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/porto/restserver/authz"
	"github.com/effective-security/porto/restserver/telemetry"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/porto/xhttp/limits"
)

const (
	// corsWildcardOrigin is the CORS.AllowedOrigins entry that allows every origin.
	corsWildcardOrigin = "*"
	// corsHeaderPrefix is the lower-case prefix of CORS response header names,
	// which an enabled CORS block owns.
	corsHeaderPrefix = "access-control-"

	// rateLookupRemoteAddr is the tollbooth IP lookup that reads r.RemoteAddr.
	rateLookupRemoteAddr = "RemoteAddr"
	// rateLookupXRealIP is the tollbooth spelling of the X-Real-Ip lookup.
	// tollbooth compares lookup names exactly, so header.XRealIP would not match.
	rateLookupXRealIP = "X-Real-IP"

	// rateLimitLogReason is the log reason for a rejected request when
	// RateLimit.LogRejections is set.
	rateLimitLogReason = "rate_limit"

	// defaultRateLimitTTL is the RateLimit.ExpirationTTL used when zero.
	defaultRateLimitTTL = 10 * time.Minute
	// minRateLimitTTL is the shortest accepted positive RateLimit.ExpirationTTL:
	// an expired bucket is recreated with a full burst, so a shorter TTL
	// would grant a burst that often instead of RequestsPerSecond.
	minRateLimitTTL = time.Second

	// defaultShutdownTimeout is how long Close waits for in-flight requests
	// when Timeout.Shutdown is zero.
	defaultShutdownTimeout = 10 * time.Second
)

// rateIPLookups lists the RateLimit.HeadersIPLookups values tollbooth
// understands. It ignores any other name, which would leave requests
// unlimited, so RateLimit.Validate rejects them.
var rateIPLookups = []string{rateLookupRemoteAddr, header.XForwardedFor, rateLookupXRealIP}

// Config is the server configuration passed to Start. It is usually
// unmarshalled from YAML/JSON; the yaml and json tags give the field names.
type Config struct {
	// DebugLogs enables verbose per-request debug logging in the gRPC/HTTP mux.
	DebugLogs bool `json:"debug_logs" yaml:"debug_logs"`

	// Description provides description of the server
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// Disabled specifies if the service is disabled
	Disabled bool `json:"disabled,omitempty" yaml:"disabled,omitempty"`

	// ClientURL is the public URL exposed to clients
	ClientURL string `json:"client_url" yaml:"client_url"`

	// ListenURLs is the list of URLs to listen on. Supported schemes are
	// http, https, unix and unixs; a URL without scheme defaults to https when
	// ServerTLS is set. URLs with the same address share one listener.
	ListenURLs []string `json:"listen_urls" yaml:"listen_urls"`

	// ServerTLS provides the TLS config for the server; required for https/unixs URLs.
	ServerTLS *TLSInfo `json:"server_tls,omitempty" yaml:"server_tls,omitempty"`

	// SkipLogPaths if set, specifies a list of paths to not log.
	// this can be used for /v1/status/node or /metrics
	SkipLogPaths []telemetry.LoggerSkipPath `json:"logger_skip_paths,omitempty" yaml:"logger_skip_paths,omitempty"`

	// PromGrpc adds the go-grpc-prometheus unary and stream interceptors.
	PromGrpc bool `json:"prom_grpc" yaml:"prom_grpc"`

	// Services is the list of service names to enable; each must have a
	// ServiceFactory registered in the map passed to Start.
	Services []string `json:"services" yaml:"services"`

	// IdentityMap configures how callers are authenticated and mapped to roles
	// (see gserver/roles). When nil an empty map is used and all callers are guests.
	IdentityMap *roles.IdentityMap `json:"identity_map" yaml:"identity_map"`

	// Authz configures path/role based authorization (see restserver/authz).
	// It is only activated when at least one of Allow, AllowAny,
	// AllowAnyExact or AllowAnyRole is set.
	Authz *authz.Config `json:"authz" yaml:"authz"`

	// CORS contains configuration for CORS.
	CORS *CORS `json:"cors,omitempty" yaml:"cors,omitempty"`

	// RateLimit contains configuration for the rate limiter
	RateLimit *RateLimit `json:"rate_limit,omitempty" yaml:"rate_limit,omitempty"`

	// TrustedProxyCIDRs permits these socket peers to supply forwarding headers.
	// By default, only the socket address is used for client IP and scheme.
	TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs,omitempty" yaml:"trusted_proxy_cidrs,omitempty"`

	// Timeouts bounds HTTP reads, cmux detection and eager TLS handshakes,
	// and, with Handler set, the execution of every request on the server.
	// Zero read deadlines select limits defaults; negative fields disable
	// them. Read does not apply to native gRPC streams, on any listener.
	// Handler is the server-side maximum deadline of REST requests and of
	// gRPC and gRPC-Web calls, streams included: a request's context expires
	// after it unless the client asked for an earlier deadline, and a stream
	// handler blocked in RecvMsg or SendMsg behind a stalled client is
	// released (with DeadlineExceeded; a send on a TLS listener fails with
	// Unavailable one second later, when the stream is reset). It is off by
	// default; set it above the longest operation the server performs.
	Timeouts limits.Timeouts `json:"timeouts,omitempty" yaml:"timeouts,omitempty"`

	// MaxRequestBody limits HTTP body bytes, including TLS gRPC/gRPC-Web streams.
	// Zero uses limits.DefaultMaxRequestBody; negative disables the limit.
	// Native gRPC on plain listeners uses MaxRecvMsgSize instead.
	MaxRequestBody int64 `json:"max_request_body,omitempty" yaml:"max_request_body,omitempty"`

	// Timeout holds the shutdown timeout. The bound on a request while the
	// server is serving is Timeouts.Handler.
	Timeout struct {
		// Shutdown is how long Close waits for in-flight requests to finish
		// before stopping the remaining ones; default 10s. It does not bound
		// a request while the server is serving: see Timeouts.Handler.
		Shutdown time.Duration `json:"shutdown,omitempty" yaml:"shutdown,omitempty"`

		// Request is the former name of Shutdown and is read when Shutdown
		// is zero; Validate rejects a configuration that sets both. Despite
		// its name it never bounded a request while the server was serving.
		//
		// Deprecated: use Shutdown.
		Request time.Duration `json:"request,omitempty" yaml:"request,omitempty"`
	} `json:"timeout" yaml:"timeout"`

	// KeepAlive settings
	KeepAlive KeepAliveCfg `json:"keep_alive" yaml:"keep_alive"`

	// MaxRecvMsgSize sets the maximum gRPC message size a client can send;
	// the MaxRecvMsgSize Option takes precedence when set.
	MaxRecvMsgSize int `json:"max_recv_msg_size,omitempty" yaml:"max_recv_msg_size,omitempty"`

	// MaxSendMsgSize sets the maximum gRPC message size the server can send;
	// the MaxSendMsgSize Option takes precedence when set.
	MaxSendMsgSize int `json:"max_send_msg_size,omitempty" yaml:"max_send_msg_size,omitempty"`

	// HTTPHeaders are static response headers set on every response served
	// by TLS listeners (they are not applied on plain http listeners).
	// While CORS is enabled, Access-Control-* names are rejected (see
	// Validate): the CORS block owns those headers.
	HTTPHeaders map[string]string `json:"http_headers,omitempty" yaml:"http_headers,omitempty"`
}

// KeepAliveCfg configures gRPC keepalive. MinTime sets the enforcement
// policy; Interval and Timeout are only applied when both are positive.
// MaxConnectionIdle is always 5 minutes.
type KeepAliveCfg struct {
	// MinTime is the minimum interval that a client should wait before pinging server.
	MinTime time.Duration `json:"min_time,omitempty" yaml:"min_time,omitempty"`

	// Interval is the frequency of server-to-client ping to check if a connection is alive.
	Interval time.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`

	// Timeout is the additional duration of wait before closing a non-responsive connection, use 0 to disable.
	Timeout time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// TLSInfo is the server TLS configuration. Cert and key files are watched
// and reloaded by pkg/transport; CRLFile and OCSPFile are currently not used.
type TLSInfo struct {
	// CertFile specifies location of the cert
	CertFile string `json:"cert,omitempty" yaml:"cert,omitempty"`

	// KeyFile specifies location of the key
	KeyFile string `json:"key,omitempty" yaml:"key,omitempty"`

	// TrustedCAFile specifies location of the trusted root CA bundle
	TrustedCAFile string `json:"trusted_ca,omitempty" yaml:"trusted_ca,omitempty"`

	// ClientCAFile specifies location of the CA bundle used to verify client certificates
	ClientCAFile string `json:"client_ca,omitempty" yaml:"client_ca,omitempty"`

	// CRLFile specifies location of the CRL
	CRLFile string `json:"crl,omitempty" yaml:"crl,omitempty"`

	// OCSPFile specifies location of the OCSP response
	OCSPFile string `json:"ocsp,omitempty" yaml:"ocsp,omitempty"`

	// MinVersion is the minimum TLS version the listeners offer: "1.2" or
	// "1.3" (also "TLS1.2", "TLS 1.3"; case and spaces are ignored). Empty
	// means TLS 1.3. An ML-DSA (post-quantum) server certificate needs TLS
	// 1.3, so Start rejects it with "1.2".
	MinVersion string `json:"min_version,omitempty" yaml:"min_version,omitempty"`

	// CipherSuites optionally restricts the enabled TLS 1.2 cipher suites, by
	// crypto/tls name. The order is ignored: Go picks the preferred mutually
	// supported suite itself. Names Go lists as insecure and TLS 1.3 suites
	// (not configurable in Go) are rejected. The list has no effect unless
	// MinVersion is "1.2": Go does not configure TLS 1.3 suites.
	CipherSuites []string `json:"cipher_suites,omitempty" yaml:"cipher_suites,omitempty"`

	// ClientCertAuth, when true, requires and verifies a client certificate;
	// otherwise a client certificate is verified only if presented.
	ClientCertAuth *bool `json:"client_cert_auth,omitempty" yaml:"client_cert_auth,omitempty"`
}

// SwaggerCfg specifies the configuration for Swagger. It is not used by
// gserver itself and is provided for services that serve Swagger files.
type SwaggerCfg struct {
	// Enabled allows Swagger
	Enabled bool `json:"enabled" yaml:"enabled"`

	// Files is a map of service name to location
	Files map[string]string `json:"files" yaml:"files"`
}

// CORS configures cross-origin handling. When enabled the REST handler is
// wrapped with github.com/rs/cors; AllowedOrigins, ExposedHeaders and
// AllowCredentials are also applied to gRPC-Web responses on TLS listeners.
// Both match origins the same way, including rs/cors origin patterns. Use
// AllowedOrigins with "*" to allow every origin; an empty list allows none.
// "*" cannot be combined with AllowCredentials: Start rejects that
// configuration (see Validate).
//
// For REST, CORS only controls whether a browser may read the response; it is
// not request or CSRF protection. A REST request from a disallowed origin
// still reaches its handler and only lacks CORS response headers, and a
// disallowed preflight gets no allow headers. gRPC-Web rejects a request from
// a disallowed origin with HTTP 403 before the service is called.
type CORS struct {
	// Enabled specifies if the CORS is enabled.
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`

	// MaxAge indicates how long (in seconds) the results of a preflight request can be cached.
	MaxAge int `json:"max_age,omitempty" yaml:"max_age,omitempty"`

	// AllowedOrigins is a list of origins a cross-domain request can be executed from.
	AllowedOrigins []string `json:"allowed_origins,omitempty" yaml:"allowed_origins,omitempty"`

	// AllowedMethods is a list of methods the client is allowed to use with cross-domain requests.
	AllowedMethods []string `json:"allowed_methods,omitempty" yaml:"allowed_methods,omitempty"`

	// AllowedHeaders is list of non simple headers the client is allowed to use with cross-domain requests.
	AllowedHeaders []string `json:"allowed_headers,omitempty" yaml:"allowed_headers,omitempty"`

	// ExposedHeaders indicates which headers are safe to expose to the API of a CORS API specification.
	ExposedHeaders []string `json:"exposed_headers,omitempty" yaml:"exposed_headers,omitempty"`

	// AllowCredentials indicates whether the request can include user credentials.
	// It requires explicit AllowedOrigins or origin patterns; "*" is rejected.
	AllowCredentials *bool `json:"allow_credentials,omitempty" yaml:"allow_credentials,omitempty"`

	// OptionsPassthrough instructs preflight to let other potential next handlers to process the OPTIONS method.
	OptionsPassthrough *bool `json:"options_pass_through,omitempty" yaml:"options_pass_through,omitempty"`

	// Debug flag adds additional output to debug server side CORS issues.
	Debug *bool `json:"debug,omitempty" yaml:"debug,omitempty"`
}

// Validate returns an error for a configuration Start cannot serve safely: an
// invalid TrustedProxyCIDRs entry, an invalid CORS block (see CORS.Validate),
// an invalid enabled RateLimit block (see RateLimit.Validate), a Timeout block
// that sets both Shutdown and its former name Request or, while CORS is
// enabled, an HTTPHeaders entry that would set an Access-Control-* header
// outside the CORS policy. Start runs the same checks.
func (c *Config) Validate() error {
	_, err := c.validate()
	return err
}

// shutdownTimeout returns how long Close waits for in-flight requests:
// Timeout.Shutdown, its former name Timeout.Request, or defaultShutdownTimeout.
func (c *Config) shutdownTimeout() time.Duration {
	return cmp.Or(c.Timeout.Shutdown, c.Timeout.Request, defaultShutdownTimeout)
}

// validate implements Validate and returns the parsed trusted proxy policy,
// so Start does not parse TrustedProxyCIDRs a second time.
func (c *Config) validate() (*identity.TrustedProxies, error) {
	if c == nil {
		return nil, errors.New("server configuration is missing")
	}
	trustedProxies, err := identity.ParseTrustedProxies(c.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	if err := c.CORS.Validate(); err != nil {
		return nil, err
	}
	if err := c.RateLimit.Validate(); err != nil {
		return nil, err
	}
	if c.Timeout.Shutdown != 0 && c.Timeout.Request != 0 {
		return nil, errors.New("timeout: set shutdown or its former name request, not both")
	}
	if _, err := c.ServerTLS.minVersion(); err != nil {
		return nil, err
	}
	if c.CORS.GetEnabled() {
		for _, name := range slices.Sorted(maps.Keys(c.HTTPHeaders)) {
			if strings.HasPrefix(strings.ToLower(name), corsHeaderPrefix) {
				return nil, errors.Newf("http_headers: %q cannot be set while cors is enabled; configure it in the cors block", name)
			}
		}
	}
	return trustedProxies, nil
}

// ParseListenURLs parses ListenURLs into URLs, returning an error for any
// malformed entry. The error names the entry by its index and does not repeat
// it, since a URL can have credentials.
func (c *Config) ParseListenURLs() ([]*url.URL, error) {
	urls := make([]*url.URL, len(c.ListenURLs))
	for i, s := range c.ListenURLs {
		s = strings.TrimSpace(s)
		u, err := url.Parse(s)
		if err != nil {
			// the error of url.Parse repeats the URL
			return nil, errors.Errorf("listen_urls[%d] is not a valid URL", i)
		}
		if !isUnixURL(u) && hasNoAuthority(s, u) {
			return nil, errors.Errorf("listen_urls[%d] has no host: the form is scheme://host:port", i)
		}
		urls[i] = u
	}
	return urls, nil
}

// hasNoAuthority reports whether s, parsed as u, has its address in another
// part than the host ("http:/127.0.0.1:80", "http:127.0.0.1:80",
// "http://127.0.0.1:80@") or has none ("http:", ""). With the empty host the
// server would listen on every interface, on a port that the system chooses;
// "http://" and nothing else asks for that.
func hasNoAuthority(s string, u *url.URL) bool {
	if u.Host != "" || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.Scheme != "" {
		s = s[len(u.Scheme)+1:]
	}
	return s != "//"
}

// Empty returns true if the receiver is nil or either CertFile or KeyFile is unset.
func (info *TLSInfo) Empty() bool {
	return info == nil || info.CertFile == "" || info.KeyFile == ""
}

// GetClientCertAuth returns true when ClientCertAuth is set and true.
func (info *TLSInfo) GetClientCertAuth() bool {
	return info.ClientCertAuth != nil && *info.ClientCertAuth
}

// minVersion parses MinVersion; a nil receiver or an empty value is
// tlsconfig.DefaultMinVersion (TLS 1.3).
func (info *TLSInfo) minVersion() (uint16, error) {
	if info == nil {
		return tlsconfig.DefaultMinVersion, nil
	}
	v, err := tlsconfig.ParseTLSVersion(info.MinVersion)
	if err != nil {
		return 0, errors.WithMessage(err, "server_tls: min_version")
	}
	return v, nil
}

// String returns a loggable summary of the TLS file locations; safe on a nil receiver.
func (info *TLSInfo) String() string {
	if info == nil {
		return ""
	}
	return fmt.Sprintf("cert=%s, key=%s, trusted-ca=%s, client-cert-auth=%v, crl-file=%s",
		info.CertFile, info.KeyFile, info.TrustedCAFile, info.GetClientCertAuth(), info.CRLFile)
}

// GetEnabled returns true when CORS is configured and enabled; safe on a nil receiver.
func (c *CORS) GetEnabled() bool {
	return c != nil && c.Enabled != nil && *c.Enabled
}

// GetDebug returns the Debug flag; safe on a nil receiver.
func (c *CORS) GetDebug() bool {
	return c != nil && c.Debug != nil && *c.Debug
}

// GetAllowCredentials returns the AllowCredentials flag; safe on a nil receiver.
func (c *CORS) GetAllowCredentials() bool {
	return c != nil && c.AllowCredentials != nil && *c.AllowCredentials
}

// Validate returns an error when an enabled CORS block combines the "*" origin
// with AllowCredentials, which would let every web origin read credentialed
// responses. A nil or disabled CORS is valid. Start calls it through
// Config.Validate.
func (c *CORS) Validate() error {
	if c.GetEnabled() && c.GetAllowCredentials() && slices.Contains(c.AllowedOrigins, corsWildcardOrigin) {
		return errors.New(`cors: allowed_origins "*" cannot be combined with allow_credentials; list explicit origins`)
	}
	return nil
}

// GetOptionsPassthrough returns the OptionsPassthrough flag; safe on a nil receiver.
func (c *CORS) GetOptionsPassthrough() bool {
	return c != nil && c.OptionsPassthrough != nil && *c.OptionsPassthrough
}

// RateLimit configures the per-client token bucket rate limiter
// (github.com/didip/tollbooth) of each listener. It answers a limited REST
// request with HTTP 429 and a limited gRPC or gRPC-Web call with
// ResourceExhausted; both are logged and counted like other responses of
// their protocol. An enabled block must pass Validate; Start rejects one
// that does not.
type RateLimit struct {
	// Enabled specifies if rate limiting is enabled.
	Enabled *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// RequestsPerSecond specifies the maximum number of requests per second
	// per client; it is also the burst size. It must be positive when Enabled:
	// with zero, tollbooth admits one request per client and then rejects
	// every later one.
	RequestsPerSecond int `json:"requests_per_second,omitempty" yaml:"requests_per_second,omitempty"`
	// ExpirationTTL specifies how long a client's token bucket is kept before
	// it is recreated with a full burst; zero selects 10 minutes. Negative
	// values and values below one second are rejected, and the TTL should
	// stay long relative to the refill interval.
	ExpirationTTL time.Duration `json:"expiration_ttl,omitempty" yaml:"expiration_ttl,omitempty"`
	// HeadersIPLookups lists the sources used to identify the client, in
	// order: "RemoteAddr", "X-Forwarded-For" or "X-Real-IP" (as spelled by
	// tollbooth; any other name is rejected because tollbooth would ignore it
	// and leave requests unlimited). The default is the trusted client
	// address derived from the socket peer and TrustedProxyCIDRs; a Unix
	// socket peer has none, so its callers are not limited. Explicit header
	// lookups can be spoofed and should be configured only when the
	// deployment guarantees they are overwritten.
	HeadersIPLookups []string `json:"headers_ip_lookups,omitempty" yaml:"headers_ip_lookups,omitempty"`
	// Metods (sic) restricts limiting to the listed HTTP methods, e.g. "GET",
	// "POST"; empty means all methods. tollbooth compares them exactly, so
	// each entry must be a single upper-case HTTP method token (RFC 9110
	// tchar characters only); any other entry is rejected because it would
	// never match and leave every request unlimited.
	Metods []string `json:"metods,omitempty" yaml:"metods,omitempty"`
	// LogRejections, when true, adds a WARNING line for each rejected
	// request with the limiter key (an IPv6 client's /64 prefix, as
	// tollbooth groups it), the socket peer, the User-Agent and the
	// forwarding headers as received. Its correlation ID (ctx) is the
	// X-Correlation-ID of a 429 and the request ID of a gRPC error. It is
	// off by default. Turn it on to check whether a load balancer's client
	// IP is the limiter key, or whether every caller shares one internal
	// peer such as 10.0.x.x.
	LogRejections *bool `json:"log_rejections,omitempty" yaml:"log_rejections,omitempty"`
}

// GetEnabled returns true when rate limiting is configured and enabled; safe on a nil receiver.
func (c *RateLimit) GetEnabled() bool {
	return c != nil && c.Enabled != nil && *c.Enabled
}

// GetLogRejections returns true when rejected requests are logged; safe on a nil receiver.
func (c *RateLimit) GetLogRejections() bool {
	return c != nil && c.LogRejections != nil && *c.LogRejections
}

// Validate returns an error when rate limiting is enabled with settings that
// would not limit as configured: a RequestsPerSecond that is not positive, a
// negative or sub-second ExpirationTTL, a HeadersIPLookups entry tollbooth
// does not understand, or a Metods entry that is not an upper-case method
// name. A nil or disabled RateLimit is valid. Start calls it through
// Config.Validate.
func (c *RateLimit) Validate() error {
	if !c.GetEnabled() {
		return nil
	}
	if c.RequestsPerSecond <= 0 {
		return errors.Newf("rate_limit: requests_per_second must be positive when enabled, got %d", c.RequestsPerSecond)
	}
	if c.ExpirationTTL < 0 {
		return errors.Newf("rate_limit: expiration_ttl must not be negative, got %s", c.ExpirationTTL)
	}
	if c.ExpirationTTL > 0 && c.ExpirationTTL < minRateLimitTTL {
		return errors.Newf("rate_limit: expiration_ttl must be at least %s, got %s", minRateLimitTTL, c.ExpirationTTL)
	}
	for _, lookup := range c.HeadersIPLookups {
		if !slices.Contains(rateIPLookups, lookup) {
			return errors.Newf("rate_limit: unsupported headers_ip_lookups entry %q; use one of %s",
				lookup, strings.Join(rateIPLookups, ", "))
		}
	}
	for _, method := range c.Metods {
		if !isUpperMethodToken(method) {
			return errors.Newf("rate_limit: metods entry %q must be an upper-case HTTP method token", method)
		}
	}
	return nil
}

// isUpperMethodToken reports whether s is a non-empty HTTP method token
// (RFC 9110 tchar characters) without lower-case letters, i.e. a value that
// can equal the method of an incoming request.
func isUpperMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isMethodTokenChar(s[i]) {
			return false
		}
	}
	return true
}

// isMethodTokenChar reports whether c is an RFC 9110 tchar other than a
// lower-case letter.
func isMethodTokenChar(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
