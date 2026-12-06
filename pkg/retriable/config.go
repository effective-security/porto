package retriable

import (
	"crypto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/x/fileutil/resolve"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"gopkg.in/yaml.v3"
)

// Config is the multi-client configuration consumed by NewFactory and
// LoadFactory: a map of client name to ClientConfig.
type Config struct {
	// Clients maps a logical client name to its configuration.
	Clients map[string]*ClientConfig `json:"clients,omitempty" yaml:"clients,omitempty"`
}

// ClientConfig is the configuration of a Client for one host.
// It is the YAML/JSON document read by LoadClient and the value of each
// entry in Config.Clients.
type ClientConfig struct {
	// Host is the base URL of the server, e.g. https://foo.bar:3444.
	Host string `json:"host" yaml:"host"`

	// TLS provides TLS config for the client
	TLS *TLSInfo `json:"tls,omitempty" yaml:"tls,omitempty"`

	// Request provides Request Policy
	Request *RequestPolicy `json:"request,omitempty" yaml:"request,omitempty"`

	// StorageFolder specifies the root folder for keys and token.
	StorageFolder string `json:"storage_folder,omitempty" yaml:"storage_folder,omitempty"`

	// AuthToken is the access token loaded by LoadAuthToken or
	// CheckAuthTokenFromEnv and used by Client.SetAuthorization.
	AuthToken *AuthToken `json:"-" yaml:"-"`

	// TokenLocation describes where AuthToken came from
	// (a file path or "env://NAME"), for logging.
	TokenLocation string `json:"-" yaml:"-"`

	storage *Storage `json:"-" yaml:"-"`
}

// Storage returns the token/key storage rooted at StorageFolder,
// creating it on first use.
func (c *ClientConfig) Storage() *Storage {
	if c.storage == nil {
		c.storage = NewStorage(c.StorageFolder)
	}
	return c.storage
}

// CheckAuthTokenFromEnv loads AuthToken from the named environment
// variable (see ParseAuthToken for the accepted formats).
// It returns false when the variable is unset or empty, and an error when
// the value is malformed or the token has expired.
func (c *ClientConfig) CheckAuthTokenFromEnv(env string) (bool, error) {
	val := os.Getenv(env)
	if val == "" {
		return false, nil
	}
	at, _, err := ParseAuthToken(val, "env://"+env)
	if err != nil {
		return true, errors.WithMessage(err, "invalid auth token")
	}
	if at.Expired() {
		return true, errors.New("auth token expired")
	}
	c.AuthToken = at
	c.TokenLocation = "env://" + env
	return true, nil
}

// LoadAuthTokenOrFromEnv sets AuthToken from the named environment variable
// when it is set, otherwise from the .auth_token file in Storage.
func (c *ClientConfig) LoadAuthTokenOrFromEnv(env string) error {
	ok, err := c.CheckAuthTokenFromEnv(env)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return c.LoadAuthToken()
}

// LoadAuthToken sets AuthToken and TokenLocation from the .auth_token file
// in Storage. It does not check expiry.
func (c *ClientConfig) LoadAuthToken() error {
	storage := c.Storage()
	if storage == nil {
		return errors.Errorf("authorization: storage not found")
	}
	at, location, err := storage.LoadAuthToken()
	if err != nil {
		return err
	}
	c.AuthToken = at
	c.TokenLocation = location
	return nil
}

// RequestPolicy is the configurable subset of Policy.
// When present in ClientConfig, its non-zero values replace TotalRetryLimit
// and RequestTimeout of DefaultPolicy; zero (or an omitted field) keeps the
// default.
type RequestPolicy struct {
	// RetryLimit sets Policy.TotalRetryLimit. Zero keeps the default (5);
	// a negative value disables retries.
	RetryLimit int `json:"retry_limit,omitempty" yaml:"retry_limit,omitempty"`
	// Timeout sets Policy.RequestTimeout (e.g. "2s"). Zero keeps the
	// default (none); a negative value also means no timeout.
	Timeout time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// TLSInfo specifies the client certificate and trust anchors, as file paths.
type TLSInfo struct {
	// CertFile specifies location of the cert
	CertFile string `json:"cert,omitempty" yaml:"cert,omitempty"`

	// KeyFile specifies location of the key
	KeyFile string `json:"key,omitempty" yaml:"key,omitempty"`

	// TrustedCAFile specifies location of the trusted Root file
	TrustedCAFile string `json:"trusted_ca,omitempty" yaml:"trusted_ca,omitempty"`
}

// Factory creates Clients from a Config, looked up either by client name
// or by host URL. When several clients share a host, the last one wins
// for ForHost/ConfigForHost.
type Factory struct {
	cfg     Config
	perHost map[string]*ClientConfig
}

// NewFactory returns a Factory for cfg. It fails when a client entry has
// no host.
func NewFactory(cfg Config) (*Factory, error) {
	perHost := map[string]*ClientConfig{}
	for name, c := range cfg.Clients {
		if c.Host == "" {
			return nil, errors.Errorf("invalid configuration: missing host: %s", name)
		}
		perHost[c.Host] = c
	}

	return &Factory{
		cfg:     cfg,
		perHost: perHost,
	}, nil
}

// LoadFactory reads a YAML Config from file (with ~ and $VAR expansion of
// all paths) and returns a Factory. Each client's StorageFolder gets a
// per-host sub-folder appended (see HostFolderName) unless already present.
func LoadFactory(file string) (*Factory, error) {
	file = resolve.ExpandPath(file)

	f, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to load config")
	}
	var cfg Config
	err = yaml.Unmarshal(f, &cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to parse config: %s", file)
	}

	for _, c := range cfg.Clients {
		c.StorageFolder = resolve.ExpandPath(c.StorageFolder)

		if c.TLS != nil {
			c.TLS.CertFile = resolve.ExpandPath(c.TLS.CertFile)
			c.TLS.KeyFile = resolve.ExpandPath(c.TLS.KeyFile)
			c.TLS.TrustedCAFile = resolve.ExpandPath(c.TLS.TrustedCAFile)
		}

		hf := HostFolderName(c.Host)
		if !strings.HasSuffix(c.StorageFolder, hf) {
			c.StorageFolder = filepath.Join(c.StorageFolder, hf)
		}
	}

	return NewFactory(cfg)
}

// CreateClient returns Client for a specified client name.
// If the name is not found in the configuration,
// a client with default settings will be returned.
func (f *Factory) CreateClient(clientName string) (*Client, error) {
	if cfg, ok := f.cfg.Clients[clientName]; ok {
		return New(*cfg)
	}
	return New(ClientConfig{})
}

// ConfigForHost returns the ClientConfig whose Host equals hostname
// (full URL, e.g. https://foo.bar:3444), or nil.
func (f *Factory) ConfigForHost(hostname string) *ClientConfig {
	return f.perHost[hostname]
}

// ForHost returns a Client for the specified host URL.
// If the host is not found in the configuration,
// a Default client for that host is returned.
func (f *Factory) ForHost(hostname string) (*Client, error) {
	if cfg, ok := f.perHost[hostname]; ok {
		logger.KV(xlog.TRACE, "host", hostname, "cfg", cfg)
		return New(*cfg)
	}
	logger.KV(xlog.DEBUG, "reason", "config_not_found", "host", hostname)
	return Default(hostname)
}

// NewForHost loads a Factory from the cfg file and returns its client for
// host. When the config file cannot be loaded, a Default client for host is
// returned instead; only a failure to build the configured client is an error.
func NewForHost(cfg, host string) (*Client, error) {
	var rc *Client
	f, err := LoadFactory(cfg)
	if err == nil {
		rc, err = f.ForHost(host)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to create client")
		}
	}
	if rc == nil {
		rc, err = Default(host)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to create client")
		}
	}
	return rc, nil
}

// LoadClient reads a single YAML ClientConfig from file (with ~ and $VAR
// expansion of all paths) and returns a Client built with New.
func LoadClient(file string) (*Client, error) {
	f, err := os.ReadFile(resolve.ExpandPath(file))
	if err != nil {
		return nil, errors.WithMessage(err, "failed to load config")
	}
	var cfg ClientConfig
	err = yaml.Unmarshal(f, &cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to parse config: %s", file)
	}
	cfg.StorageFolder = resolve.ExpandPath(cfg.StorageFolder)
	if cfg.TLS != nil {
		cfg.TLS.CertFile = resolve.ExpandPath(cfg.TLS.CertFile)
		cfg.TLS.KeyFile = resolve.ExpandPath(cfg.TLS.KeyFile)
		cfg.TLS.TrustedCAFile = resolve.ExpandPath(cfg.TLS.TrustedCAFile)
	}

	return New(cfg)
}

// WithStorage replaces the token/key storage used by SetAuthorization.
func (c *Client) WithStorage(storage *Storage) *Client {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.Config.storage = storage
	return c
}

// SetAuthorization adds the Authorization header from Config.AuthToken,
// loading it from Storage when not yet set. For DPoP tokens the private key
// named by the token's dpop_jkt is loaded from Storage and every request is
// signed. It is a no-op for hosts that are not https:// or unixs://, and an
// error when the token is missing or expired.
func (c *Client) SetAuthorization() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	host := c.host
	// Allow to use Bearer only over TLS connection
	if !strings.HasPrefix(host, "https") &&
		!strings.HasPrefix(host, "unixs") {
		//return errors.Errorf("authorization header: tls required")
		return nil
	}

	if c.Config.AuthToken == nil {
		err := c.Config.LoadAuthToken()
		if err != nil {
			return err
		}
	}
	at := c.Config.AuthToken
	logger.KV(xlog.DEBUG,
		"token_location", c.Config.TokenLocation,
		"expires", at.Expires)

	if at.Expired() {
		return errors.Errorf("authorization: token expired")
	}

	tokenType := at.TokenType
	var signer dpop.Signer
	if at.DpopJkt != "" {
		storage := c.Config.Storage()
		if storage == nil {
			return errors.Errorf("authorization: storage not found")
		}
		k, _, err := storage.LoadKey(at.DpopJkt)
		if err != nil {
			return errors.WithMessagef(err, "unable to load key for DPoP: %s", at.DpopJkt)
		}
		privateKey, ok := k.Key.(crypto.Signer)
		if !ok {
			return errors.New("DPoP key is not a private signer")
		}
		tokenType = "DPoP"
		signer, err = dpop.NewSigner(privateKey)
		if err != nil {
			return errors.WithMessage(err, "unable to create DPoP signer")
		}
	}
	authHeader := at.AccessToken
	if tokenType != "" {
		authHeader = tokenType + " " + authHeader
	}
	if c.headers == nil {
		c.headers = map[string]string{}
	}
	c.headers[header.Authorization] = authHeader
	c.dpopSigner = signer

	return nil
}

// getValue returns a Query parameter
func getValue(vals url.Values, name string) string {
	v, ok := vals[name]
	if !ok || len(v) == 0 {
		return ""
	}
	return v[0]
}

// HostFolderName returns the storage sub-folder name derived from a host
// URL: the host[:port] part with ":" replaced by "_",
// e.g. "https://foo.bar:3444" -> "foo.bar_3444".
func HostFolderName(host string) string {
	u, err := url.Parse(host)
	if err == nil {
		host = u.Host
	}

	s := strings.NewReplacer(":", "_", "/", string(os.PathSeparator)).Replace(host)
	return strings.Trim(s, "_:/")
}
