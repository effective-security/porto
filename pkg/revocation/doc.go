// Package revocation provides a revocation service for JWT tokens.
// It implements jwt.Revocation interface and uses a cache.Provider to store the revoked tokens.
//
// A token that was revoked fails with ErrRevoked. When the cache does not
// answer, no token is accepted, and the error is an *httperror.Error with
// HTTP 503 instead: the token may be good, and the client should try again.
//
// Example:
//
//	func provideJwt(ctx context.Context, cfg *config.Configuration, dp dataprotection.Provider, cache cache.Provider) (jwt.Parser, jwt.Signer, error) {
//		var provider jwt.Provider
//		var err error
//		if cfg.Auth.JWT != "" {
//			provider, err = jwt.LoadProvider(ctx, cfg.Auth.JWT, nil)
//			if err != nil {
//				return nil, nil, err
//			}
//		}
//		// we encrypt Personal Access Token (pat.),
//		// the accesstoken provider handles both, encrypted PAT and plain JWT
//		at := accesstoken.New(dp, provider)
//		at.SetRevocation(revocation.New(cache))
//		return at, at, nil
//	}
package revocation
