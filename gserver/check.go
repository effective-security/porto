package gserver

import (
	"github.com/effective-security/xpki/v2/jwt"
)

// Check reports whether Start would refuse cfg, with the error of Start, for
// a dry run of a service. It checks Config.Validate, the scheme of each of
// ListenURLs against ServerTLS and its port, the files of ServerTLS with its
// minimum version and cipher suites, IdentityMap and Authz. It opens no address and
// starts no goroutine, so it does not tell whether an address is free; it
// does not look at Services, which are built by their factories.
//
// parser is the token parser of the container, or nil when it has none; it
// is needed when IdentityMap enables JWT or DPoP. Pass the options of Start:
// WithTLSFileReader is the reader of the files here too.
func Check(cfg *Config, parser jwt.Parser, opts ...Option) error {
	if _, err := cfg.validate(); err != nil {
		return err
	}
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt.apply(&o)
		}
	}

	urls, err := cfg.ParseListenURLs()
	if err != nil {
		return err
	}
	tlsInfo, err := newTLSInfo(cfg, o.tlsFileReader)
	if err != nil {
		return err
	}
	if tlsInfo != nil {
		if err = tlsInfo.Check(); err != nil {
			return err
		}
	}
	if err = resolveListenURLs(urls, tlsInfo != nil); err != nil {
		return err
	}

	if _, err = newIdentityProvider(cfg, parser, o.dpopReplayCache); err != nil {
		return err
	}
	_, err = newAuthz(cfg.Authz)
	return err
}
