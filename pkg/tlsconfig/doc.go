// Package tlsconfig builds tls.Config values from PEM files and keeps the
// certificate fresh with a file-polling reloader.
//
// Entry points:
//
//   - NewServerTLSFromFiles / NewClientTLSFromFiles build a tls.Config with
//     MinVersion TLS 1.3 (DefaultMinVersion) and ALPN "h2","http/1.1" from
//     cert, key and optional CA bundle files. Keys may be RSA, ECDSA, Ed25519
//     or ML-DSA (FIPS 204, PKCS#8 seed form). An optional
//     "<cert basename>.ocsp" file next to the certificate is loaded as an
//     OCSP staple if it is valid and not expired.
//   - ClientTLS holds the client TLS settings of a YAML configuration (cert,
//     key, trusted_ca, min_version), and its Config builds the tls.Config.
//   - SetMinVersion lowers a config to TLS 1.2 for older peers, and
//     ParseTLSVersion reads "1.2"/"1.3" from configuration. Go signs with
//     ML-DSA only in TLS 1.3, so SetMinVersion rejects TLS 1.2 for a config
//     holding an ML-DSA certificate (IsMLDSACertificate).
//   - KeypairReloader polls the cert/key files' modification times on a ticker
//     and reloads them (also forced once per hour). Use GetKeypairFunc as
//     tls.Config.GetCertificate on servers and GetClientCertificateFunc as
//     tls.Config.GetClientCertificate on clients.
//   - NewHTTPTransportWithReloader returns an http.RoundTripper whose client
//     certificate is swapped in on reload.
//   - WithFileReader is an option of every function that loads files, and of
//     ClientTLS.Config: it reads them, at each reload too, with a reader of
//     the caller in place of os.ReadFile.
//   - UpdateCipherSuites maps cipher suite names to tls.Config.CipherSuites.
//     The names come from tls.CipherSuites; suites in tls.InsecureCipherSuites
//     and TLS 1.3 suites (not configurable in Go) are rejected.
//
// Server example:
//
//	cfg, err := tlsconfig.NewServerTLSFromFiles(certFile, keyFile, trustedCAFile, clientCAFile, tls.VerifyClientCertIfGiven)
//	if err != nil {
//		return err
//	}
//	reloader, err := tlsconfig.NewKeypairReloader("", certFile, keyFile, 5*time.Minute)
//	if err != nil {
//		return err
//	}
//	defer reloader.Close()
//	cfg.GetCertificate = reloader.GetKeypairFunc()
//	cfg.Certificates = nil // use the callback even when a client omits SNI
//
// Client example:
//
//	cfg, reloader, err := tlsconfig.NewClientTLSWithReloader(certFile, keyFile, rootsFile, 5*time.Minute)
//	if err != nil {
//		return err
//	}
//	defer reloader.Close()
//	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
//
// An expired certificate is rejected during reload. If the current
// certificate later expires, the GetCertificate and GetClientCertificate
// callbacks return an error instead of serving it.
package tlsconfig
