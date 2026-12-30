dtls
====

## Negotiated parameters

`Event::Connected(parameters)` reports the completed DTLS handshake's
`NegotiatedParameters`: protocol version, SRTP profile, cipher suite, key
exchange group, peer handshake signature scheme, and peer authentication method.
The type is exported from `str0m` and `str0m::crypto::dtls`.

These parameters are re-exported from dimpl and shared by dimpl-based and native
OpenSSL providers. The signature scheme describes the verified handshake signature, not
the signature on the peer's certificate. Certificate authentication proves
possession of the private key; it does not replace fingerprint verification.

Applications matching the former unit event must now use
`Event::Connected(parameters)` or `Event::Connected(_)`.

The native OpenSSL provider remains restricted to DTLS 1.2, including when
linked against newer OpenSSL versions that also support DTLS 1.3.

With native OpenSSL before 3.0, `key_exchange_group` may be `None` on the server
because the negotiated group is no longer available after the handshake.
With OpenSSL before 1.1.1 or LibreSSL, `peer_signature_scheme` is `None` because
the required signature query is unavailable. These values mean that metadata
could not be reported, not that key exchange or peer authentication was skipped.
The handshake and fingerprint verification are unchanged.

## OpenSSL

This DTLS impl uses openssl, but we want to change this for a pure Rust variant. To do so,
we want a TLS library as the foundation, and Rust gold standard for that is Rustls. However,
Rustls doesn't currently expose the primitives needed for DTLS. They seem open to a PR
with such additions, and even offered to coach, see 
[this issue](https://github.com/rustls/rustls/issues/40).

Thus the way forward is to:

1. Make a PR in Rustls to expose needed DTLS primitives.
2. Remove dependency on OpenSSL here.
