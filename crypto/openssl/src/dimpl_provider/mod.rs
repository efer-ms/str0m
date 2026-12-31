//! OpenSSL cryptographic provider for dimpl.
//!
//! This module implements the dimpl crypto provider traits using
//! OpenSSL for cryptographic operations.

#[cfg(not(any(feature = "fips140", osslconf = "OPENSSL_NO_CHACHA")))]
mod chacha20;
mod cipher_suite;
mod hash;
mod hmac;
mod kx_group;
mod sign;
pub(crate) mod srtp;
#[cfg(any(ossl300, not(feature = "fips140")))]
mod x25519;
#[cfg(ossl300)]
mod x25519_mlkem768;

use dimpl::crypto::{CryptoProvider, SecureRandom};

/// Get the OpenSSL based crypto provider for dimpl.
pub(crate) fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: cipher_suite::cipher_suites(),
        dtls13_cipher_suites: cipher_suite::dtls13_cipher_suites(),
        kx_groups: kx_group::kx_groups(),
        signature_verification: &sign::SIGNATURE_VERIFIER,
        key_provider: &sign::KEY_PROVIDER,
        secure_random: &SECURE_RANDOM,
        hash_provider: &hash::HASH_PROVIDER,
        hmac_provider: &hmac::HMAC_PROVIDER,
    }
}

#[derive(Debug)]
struct OsslSecureRandom;

impl SecureRandom for OsslSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), dimpl::CryptoError> {
        openssl::rand::rand_bytes(buf)
            .map_err(|_| dimpl::CryptoError::OperationFailed(dimpl::CryptoOperation::FillRandom))
    }
}

static SECURE_RANDOM: OsslSecureRandom = OsslSecureRandom;

#[cfg(test)]
mod tests {
    #[cfg(ossl300)]
    use super::*;

    #[test]
    #[cfg(ossl300)]
    fn unavailable_algorithms_are_not_advertised() {
        const CHILD: &str = "STR0M_TEST_UNAVAILABLE_ALGORITHMS";
        let Ok(mode) = std::env::var(CHILD) else {
            for mode in ["available", "unavailable"] {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "dimpl_provider::tests::unavailable_algorithms_are_not_advertised",
                        "--nocapture",
                    ])
                    .env(CHILD, mode)
                    .status()
                    .unwrap();
                assert!(status.success(), "availability test failed for {mode}");
            }
            return;
        };

        // Change process-wide properties only in an isolated test process.
        openssl::init();
        let cert = crate::cert::generate_certificate_impl().unwrap();
        unsafe extern "C" {
            fn EVP_set_default_properties(
                ctx: *mut openssl_sys::OSSL_LIB_CTX,
                properties: *const std::ffi::c_char,
            ) -> std::ffi::c_int;
        }
        let set_properties = |properties: &std::ffi::CStr| {
            let result =
                unsafe { EVP_set_default_properties(std::ptr::null_mut(), properties.as_ptr()) };
            assert_eq!(result, 1);
        };
        let available = mode == "available";
        if !available {
            set_properties(c"provider=str0m-unavailable");
        }
        let provider = default_provider();
        assert_eq!(!provider.cipher_suites.is_empty(), available);
        assert_eq!(!provider.dtls13_cipher_suites.is_empty(), available);
        assert_eq!(!provider.kx_groups.is_empty(), available);
        let profiles = srtp::profiles();
        assert_eq!(!profiles.is_empty(), available);
        if available {
            assert_eq!(profiles, dimpl::crypto::SrtpProfile::ALL);
        } else {
            use str0m_proto::crypto::DtlsVersion;
            use str0m_proto::crypto::dtls::DtlsProvider;

            let result = crate::dtls::OsslDtlsProvider.new_dtls(
                &cert,
                std::time::Instant::now(),
                DtlsVersion::Auto,
                None,
            );
            let error = result.expect_err("DTLS requires an available SRTP profile");
            assert!(error.to_string().contains("No OpenSSL SRTP profiles"));
        }

        set_properties(if available {
            c"provider=str0m-unavailable"
        } else {
            c""
        });
        let cached = default_provider();
        assert_eq!(cached.cipher_suites.len(), provider.cipher_suites.len());
        assert_eq!(
            cached.dtls13_cipher_suites.len(),
            provider.dtls13_cipher_suites.len()
        );
        assert_eq!(cached.kx_groups.len(), provider.kx_groups.len());
        assert_eq!(srtp::profiles(), profiles);
    }
}

#[cfg(test)]
pub(super) mod test_utils {
    pub fn hex_to_vec(hex: &str) -> Vec<u8> {
        assert!(hex.len() % 2 == 0, "hex string must have even length");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn to_hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}
