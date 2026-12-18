//! HMAC implementations using OpenSSL.

use dimpl::crypto::HmacProvider;
use dimpl::{CryptoError, CryptoOperation};

use crate::hmac::{HmacHash, hmac};

#[derive(Debug)]
pub(super) struct OsslHmacProvider;

impl HmacProvider for OsslHmacProvider {
    fn hmac(
        &self,
        hash: dimpl::HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let hash = match hash {
            dimpl::HashAlgorithm::SHA256 => HmacHash::Sha256,
            dimpl::HashAlgorithm::SHA384 => HmacHash::Sha384,
            _ => return Err(CryptoError::UnsupportedHmacHash(hash)),
        };
        hmac(hash, key, &[data], out)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputeHmac))
    }
}

pub(super) static HMAC_PROVIDER: OsslHmacProvider = OsslHmacProvider;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dimpl_provider::test_utils::{hex_to_vec, to_hex};

    // RFC 4231 Test Case 1
    #[test]
    fn hmac_sha256_rfc4231_case1() {
        let key = hex_to_vec("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let data = b"Hi There";
        let result = OsslHmacProvider.hmac_sha256(&key, data).unwrap();
        assert_eq!(
            to_hex(&result),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    // RFC 4231 Test Case 2
    #[test]
    fn hmac_sha256_rfc4231_case2() {
        let result = OsslHmacProvider
            .hmac_sha256(b"Jefe", b"what do ya want for nothing?")
            .unwrap();
        assert_eq!(
            to_hex(&result),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    // RFC 4231 Test Case 3
    #[test]
    fn hmac_sha256_rfc4231_case3() {
        let key = hex_to_vec("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let data = hex_to_vec(
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\
             dddddddddddddddddddddddddddddddddddd",
        );
        let result = OsslHmacProvider.hmac_sha256(&key, &data).unwrap();
        assert_eq!(
            to_hex(&result),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn hmac_sha384_rfc4231_case1() {
        let mut result = [0; dimpl::HashAlgorithm::SHA384.output_len()];
        let written = OsslHmacProvider
            .hmac(
                dimpl::HashAlgorithm::SHA384,
                &[0x0b; 20],
                b"Hi There",
                &mut result,
            )
            .unwrap();
        assert_eq!(written, result.len());
        assert_eq!(
            to_hex(&result),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
             faea9ea9076ede7f4af152e8b2fa9cb6"
        );
    }

    #[test]
    fn hmac_failures_preserve_error_mapping_and_output() {
        let mut output = [0xa5; 16];
        let error = OsslHmacProvider
            .hmac(dimpl::HashAlgorithm::SHA1, b"key", b"data", &mut output)
            .unwrap_err();
        assert!(matches!(
            error,
            CryptoError::UnsupportedHmacHash(dimpl::HashAlgorithm::SHA1)
        ));
        let error = OsslHmacProvider
            .hmac(dimpl::HashAlgorithm::SHA256, b"key", b"data", &mut output)
            .unwrap_err();
        assert!(matches!(
            error,
            CryptoError::OperationFailed(CryptoOperation::ComputeHmac)
        ));
        assert_eq!(output, [0xa5; 16]);
    }
}
