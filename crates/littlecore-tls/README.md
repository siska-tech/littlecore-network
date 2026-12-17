# LittleCore TLS (TinyTLS)

**Experimental.** TLS 1.3 client over caller-provided record and handshake buffers. The library is no_std, allocation-free, and forbids unsafe code. Uses RustCrypto for SHA-256, HMAC, HKDF, AES-GCM and P-256.

| Area | Scope |
|---|---|
| Protocol | TLS 1.3 client, TLS_AES_128_GCM_SHA256, secp256r1 ECDHE, ecdsa_secp256r1_sha256 |
| Nano | Configured SPKI pins plus optional record size reduction |
| Micro | SPKI pin or WebPKI chosen per connection, plus optional record size reduction |
| Standard | WebPKI and full-size records |
| Outside scope | TLS 1.2, server mode, resumption, 0-RTT, client certificates, online certificate revocation |

The caller provides a pin or trust anchors, a trustworthy clock and the intended server DNS name for WebPKI. The client verifies the constrained certificate chain and name, CertificateVerify, Finished and authenticated records. Failure is terminal for that connection. There is no fallback to a different trust policy or plaintext. The transport adapter has a handshake deadline and reports an unclean EOF. See the API reference for certificate algorithm, depth and record limits.

In production code use `Client::start` or `TlsStream::start` with `littlecore_rng::QualifiedRng`. No entropy source is approved in this repository. The example shows the type boundary and performs no connection. The default features omit `test-rng`. Downstream workspaces must keep test-only features and their transitive feature unification out of their production build.

Historical strict ARM links used a development workspace with reviewed RustCrypto panic-path patches. This public workspace uses the registry versions. Host and ARM builds here establish compilation and tested behavior for the published configuration. A dependency-wide panic-free guarantee and the development resource figures do not carry over to an arbitrary consumer's build. Independent product security review remains pending.
