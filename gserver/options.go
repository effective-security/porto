package gserver

import (
	"net/http"

	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"google.golang.org/grpc"
)

// Middleware wraps an http.Handler; it is applied by WithMiddleware.
type Middleware func(handler http.Handler) http.Handler

// Option customizes a Server created by Start.
type Option interface {
	apply(*options)
}

// WithMiddleware adds an HTTP middleware to the REST handler chain. It runs
// after the built-in middlewares (identity, authz, logging), closest to the
// router; multiple middlewares wrap in the order given.
func WithMiddleware(otherHandler Middleware) Option {
	return newFuncOption(func(o *options) {
		o.handlers = append(o.handlers, otherHandler)
	})
}

// WithUnaryServerInterceptor appends a gRPC unary interceptor after the
// built-in chain (panic recovery, correlation, logging, rate limit,
// validation, identity, authz).
func WithUnaryServerInterceptor(other grpc.UnaryServerInterceptor) Option {
	return newFuncOption(func(o *options) {
		o.unary = append(o.unary, other)
	})
}

// WithStreamServerInterceptor appends a gRPC stream interceptor after the
// built-in chain (logging, correlation, rate limit, identity, authz).
func WithStreamServerInterceptor(other grpc.StreamServerInterceptor) Option {
	return newFuncOption(func(o *options) {
		o.stream = append(o.stream, other)
	})
}

// MaxRecvMsgSize sets the maximum gRPC message size a client can send,
// overriding Config.MaxRecvMsgSize.
func MaxRecvMsgSize(size int) Option {
	return newFuncOption(func(o *options) {
		o.maxRecvMsgSize = size
	})
}

// MaxSendMsgSize sets the maximum gRPC message size the server can send,
// overriding Config.MaxSendMsgSize.
func MaxSendMsgSize(size int) Option {
	return newFuncOption(func(o *options) {
		o.maxSendMsgSize = size
	})
}

// WithDPoPReplayCache refuses a DPoP proof that was used before, over REST,
// gRPC and gRPC-Web; see roles.WithReplayCache. Every instance of a server
// needs a cache over the same store, which a cache.Provider over Redis is:
//
//	replay, err := dpop.NewSharedReplayCache(cacheProvider, dpop.SharedReplayCacheConfig{})
//
// When the store fails the proof is refused with HTTP 503 (Unavailable).
// Without this option, or with a
// nil cache, a proof can be replayed while it is valid (about 10 minutes).
func WithDPoPReplayCache(cache dpop.ReplayCache) Option {
	return newFuncOption(func(o *options) {
		o.dpopReplayCache = cache
	})
}

// WithTLSFileReader reads the files of Config.ServerTLS (the certificate, the
// key, the CA files and the OCSP staple) with reader in place of os.ReadFile,
// at each reload too; see tlsconfig.WithFileReader.
func WithTLSFileReader(reader tlsconfig.FileReader) Option {
	return newFuncOption(func(o *options) {
		o.tlsFileReader = reader
	})
}

type options struct {
	handlers       []Middleware
	unary          []grpc.UnaryServerInterceptor
	stream         []grpc.StreamServerInterceptor
	maxRecvMsgSize int
	maxSendMsgSize int
	// dpopReplayCache records the accepted DPoP proofs
	dpopReplayCache dpop.ReplayCache
	// tlsFileReader reads the files of ServerTLS; nil is os.ReadFile
	tlsFileReader tlsconfig.FileReader
}

type funcOption struct {
	f func(*options)
}

func (fo *funcOption) apply(o *options) {
	fo.f(o)
}

func newFuncOption(f func(*options)) *funcOption {
	return &funcOption{
		f: f,
	}
}
