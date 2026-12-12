# str0m-openssl

OpenSSL backend for [str0m](https://github.com/algesten/str0m).

## Usage

The primary way to use this backend is via the `openssl` feature flag in `str0m`:

```toml
[dependencies]
str0m = { version = "0.14", default-features = false, features = ["openssl"] }
```

### DTLS 1.3 Support

DTLS 1.3 support is present through the use of Dimpl. In order to enable this, you
instead should enabled the `openssl-dimpl` feature from str0m. This is currently kept
separate but may become the only implementation in the future.

```toml
[dependencies]
str0m = { version = "0.14", default-features = false, features = ["openssl-dimpl"] }
```

With OpenSSL 3.5 or later, the dimpl backend prefers X25519MLKEM768 hybrid
post-quantum key exchange for DTLS 1.3 when the active provider supplies both
X25519 and ML-KEM-768. If either is unavailable (for example, in a `no-ml-kem`
build), or when built against older OpenSSL versions, the backend offers only
classical groups. Classical groups also remain available for older peers and DTLS 1.2.

**FIPS note:** X25519MLKEM768 is also enabled with `fips140`. Although ML-KEM is
standardized in FIPS 203, its X25519 component is not a FIPS-approved key exchange,
so this hybrid is an exception to the feature's usual algorithm restrictions.
Enabling `fips140` does not make hybrid key exchange FIPS 140 compliant; a strict
OpenSSL FIPS provider may reject it. Standalone X25519 remains excluded.

## Advanced: Direct usage

For advanced use cases, you can use this crate directly without enabling the feature flag:

```rust
use str0m::Rtc;
use std::sync::Arc;

// Set as process-wide default
str0m_openssl::default_provider().install_process_default();

// Or configure per-instance
let rtc = Rtc::builder()
    .set_crypto_provider(Arc::new(str0m_openssl::default_provider()))
    .build();
```
