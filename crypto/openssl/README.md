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

With OpenSSL 3.0 or later, the dimpl backend prefers X25519MLKEM768 hybrid
post-quantum key exchange for DTLS 1.3 when the active provider supplies both
X25519 and ML-KEM-768. OpenSSL 3.5+ supplies ML-KEM natively; earlier versions
require a provider such as SymCrypt (for example, on Azure Linux 3 with OpenSSL
3.3). The backend checks a complete hybrid exchange before advertising the group,
including key generation, public-key export/import, and encapsulation/decapsulation.
The capability result (success or failure) is cached once per process using a
thread-safe initialization. Configure providers and default properties before
creating the first DTLS instance; later configuration changes do not refresh this
cache. Only the capability result is cached, never keys or shared secrets.
If these operations are unavailable (for example, in a `no-ml-kem` build), or when
built against OpenSSL older than 3.0, the backend offers only classical groups.
Classical groups also remain available for older peers and DTLS 1.2.

Validated dimpl configurations are reused from a synchronized, process-wide cache
of up to eight MTU/test-mode combinations, avoiding repeated crypto self-tests
during connection setup. Validation runs outside the cache lock, so a new
configuration does not block hits or validation for other keys. Eviction does
not affect existing connections. Configure
OpenSSL providers and default properties consistently across threads before the
first connection and keep them unchanged afterward; cached configurations are not
revalidated when provider settings change. Certificates, connection RNGs and
ephemeral keys are never shared through this cache, and failed builds are not cached.
A panic while building a configuration does not disable the cache.

To use the system SymCrypt provider, build with `openssl-dimpl` without `vendored`,
link against the system OpenSSL, and ensure the provider is activated through the
OpenSSL configuration loaded by the application. The presence of an algorithm in
`openssl list -kem-algorithms` alone does not establish that all required operations
work in the application's provider configuration.
ChaCha20 cipher suites are omitted when the system OpenSSL is built without
ChaCha20 support, as on Azure Linux 3; AES-GCM suites remain available.

The dimpl backend reuses per-key, direction-specific AEAD contexts across records
and encrypts and decrypts records in place. Each record resets its nonce, AAD and
authentication tag; failed operations discard their context before the next record.
Failed in-place updates wipe potentially modified payloads. Decryption failures
wipe the entire record, including the tag, rather than reconstructing ciphertext.
Records too short to contain a tag are rejected without modification.
DTLS 1.3 record-number masks
re-key a cached per-thread cipher context instead of creating one per record.
On OpenSSL 3, ECDHE keys are generated and imported as provider-native keys. Hash
contexts retain incremental digest state and finalize cloned snapshots. ECDSA
signatures and classical shared secrets use bounded temporary buffers, with
shared secrets zeroized after copying to the caller.
These optimizations do not change the crypto provider traits or wire formats.

Shared SHA-1 hashing checks OpenSSL errors instead of using the unchecked one-shot
SHA-1 API. HMAC uses provider-aware `EVP_MAC` on OpenSSL 3 and retains the
`PKey`/`Signer` implementation on older versions. Multipart input is processed
incrementally, and caller output is updated only after a successful operation.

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
