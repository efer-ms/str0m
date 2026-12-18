//! SHA-1 hash and HMAC implementations using OpenSSL.

use openssl::hash::MessageDigest;

use str0m_proto::crypto::{Sha1HmacProvider, Sha1Provider};

#[derive(Debug)]
pub(super) struct OsslSha1Provider;

impl Sha1Provider for OsslSha1Provider {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        let digest = openssl::hash::hash(MessageDigest::sha1(), data).expect("SHA-1 hash");
        let mut result = [0; 20];
        result.copy_from_slice(&digest);
        result
    }
}

// ============================================================================
// SHA1 HMAC Provider Implementation
// ============================================================================

pub(super) struct OsslSha1HmacProvider;

impl std::fmt::Debug for OsslSha1HmacProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslSha1HmacProvider").finish()
    }
}

impl Sha1HmacProvider for OsslSha1HmacProvider {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let mut hash = [0u8; 20];
        crate::hmac::hmac(crate::hmac::HmacHash::Sha1, key, payloads, &mut hash)
            .expect("SHA-1 HMAC");
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_multipart_hmac_known_vectors() {
        assert_eq!(
            OsslSha1Provider.sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
        // RFC 2202, test case 1.
        assert_eq!(
            OsslSha1HmacProvider.sha1_hmac(&[0x0b; 20], &[b"Hi ", b"", b"There"]),
            [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00,
            ]
        );
    }

    #[cfg(ossl300)]
    #[test]
    fn provider_failure_is_reported() {
        use std::io::Write;

        const CHILD_ENV: &str = "STR0M_TEST_SHA1_PROVIDER_FAILURE";
        if std::env::var_os(CHILD_ENV).is_some() {
            assert!(std::panic::catch_unwind(|| OsslSha1Provider.sha1(b"abc")).is_err());
            let mut output = [0xa5; 20];
            let result =
                crate::hmac::hmac(crate::hmac::HmacHash::Sha1, b"key", &[b"data"], &mut output);
            assert!(result.is_err());
            assert_eq!(output, [0xa5; 20]);
            assert!(
                std::panic::catch_unwind(|| OsslSha1HmacProvider.sha1_hmac(b"key", &[b"data"]))
                    .is_err()
            );
            return;
        }
        // OpenSSL configuration is process-global: never change it in this test process.
        let config = std::env::temp_dir().join(format!(
            "str0m-openssl-unavailable-provider-{}.cnf",
            std::process::id()
        ));
        std::fs::File::create_new(&config)
            .unwrap()
            .write_all(
                b"openssl_conf = init\n\
                  [init]\nalg_section = algorithms\n\
                  [algorithms]\ndefault_properties = provider=str0m-test-unavailable\n",
            )
            .unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "sha1::tests::provider_failure_is_reported"])
            .env(CHILD_ENV, "1")
            .env("OPENSSL_CONF", &config)
            .output();
        std::fs::remove_file(config).unwrap();
        let result = result.unwrap();
        assert!(
            result.status.success(),
            "isolated provider failure test failed:\n{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
