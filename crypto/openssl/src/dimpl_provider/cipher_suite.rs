//! Cipher suite implementations using OpenSSL.

use dimpl::crypto::SupportedDtls12CipherSuite;
use dimpl::crypto::SupportedDtls13CipherSuite;
use dimpl::crypto::{Aad, Cipher, Dtls12CipherSuite, HashAlgorithm, Nonce};
use dimpl::crypto::{Buf, Dtls13CipherSuite, TmpBuf};
use dimpl::{CryptoError, CryptoOperation};

use openssl::cipher::CipherRef;
use openssl::cipher_ctx::CipherCtx;
use zeroize::{Zeroize, Zeroizing};

const AEAD_TAG_LEN: usize = 16;
const MAX_AEAD_KEY_LEN: usize = 256 / 8;
// Reserve one AES block for OpenSSL's update/final output requirements.
const AEAD_OUTPUT_SLACK: usize = 16;

// ============================================================================
// Shared AEAD helpers
// ============================================================================

pub(super) struct Aead {
    cipher: fn() -> &'static CipherRef,
    key: Zeroizing<[u8; MAX_AEAD_KEY_LEN]>,
    key_len: usize,
    encrypt_ctx: Option<CipherCtx>,
    decrypt_ctx: Option<CipherCtx>,
    staging: Zeroizing<Vec<u8>>,
}

impl Aead {
    pub(super) fn new(cipher: fn() -> &'static CipherRef, key: &[u8]) -> Self {
        let mut stored_key = Zeroizing::new([0; MAX_AEAD_KEY_LEN]);
        stored_key[..key.len()].copy_from_slice(key);
        Self {
            cipher,
            key: stored_key,
            key_len: key.len(),
            encrypt_ctx: None,
            decrypt_ctx: None,
            staging: Zeroizing::new(Vec::new()),
        }
    }

    pub(super) fn encrypt(
        &mut self,
        plaintext: &mut Buf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        let mut ctx = self.encrypt_ctx.take();
        let result = (|| {
            if let Some(ctx) = &mut ctx {
                ctx.encrypt_init(None, None, Some(&nonce))?;
            } else {
                let mut new_ctx = CipherCtx::new()?;
                new_ctx.encrypt_init(
                    Some((self.cipher)()),
                    Some(&self.key[..self.key_len]),
                    Some(&nonce),
                )?;
                ctx = Some(new_ctx);
            }
            let ctx = ctx.as_mut().expect("initialized encryption context");
            ctx.cipher_update(&aad, None)?;

            // Retain capacity, not length, so small records after a large one
            // do not need to wipe the entire high-water allocation.
            let required = plaintext.len() + AEAD_TAG_LEN + AEAD_OUTPUT_SLACK;
            self.staging.resize(required, 0);
            let count = ctx.cipher_update(plaintext, Some(&mut self.staging))?;
            let final_count = ctx.cipher_final(&mut self.staging[count..])?;
            let ct_len = count + final_count;
            ctx.tag(&mut self.staging[ct_len..ct_len + AEAD_TAG_LEN])?;
            plaintext.clear();
            plaintext.extend_from_slice(&self.staging[..ct_len + AEAD_TAG_LEN]);
            Ok::<_, openssl::error::ErrorStack>(())
        })();
        self.staging.as_mut_slice().zeroize();
        if result.is_ok() {
            self.encrypt_ctx = ctx;
        }
        // Any failed operation drops its context, so recovery always starts fresh.
        result.map_err(|_| CryptoError::OperationFailed(CryptoOperation::Encrypt))
    }

    pub(super) fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(CryptoError::CiphertextTooShort {
                minimum: AEAD_TAG_LEN as u8,
                actual: ciphertext.len() as u8,
            });
        }
        let ct_len = ciphertext.len() - AEAD_TAG_LEN;
        let mut ctx = self.decrypt_ctx.take();
        let result = (|| {
            let (ct, tag) = ciphertext.as_ref().split_at(ct_len);
            if let Some(ctx) = &mut ctx {
                ctx.decrypt_init(None, None, Some(&nonce))?;
            } else {
                let mut new_ctx = CipherCtx::new()?;
                new_ctx.decrypt_init(
                    Some((self.cipher)()),
                    Some(&self.key[..self.key_len]),
                    Some(&nonce),
                )?;
                ctx = Some(new_ctx);
            }
            let ctx = ctx.as_mut().expect("initialized decryption context");
            ctx.cipher_update(&aad, None)?;
            ctx.set_tag(tag)?;
            let required = ct_len + AEAD_OUTPUT_SLACK;
            self.staging.resize(required, 0);
            let count = ctx.cipher_update(ct, Some(&mut self.staging))?;
            let final_count = ctx.cipher_final(&mut self.staging[count..])?;
            let pt_len = count + final_count;
            // Authentication must succeed before the caller's ciphertext changes.
            ciphertext.truncate(pt_len);
            ciphertext.as_mut().copy_from_slice(&self.staging[..pt_len]);
            Ok::<_, openssl::error::ErrorStack>(())
        })();
        self.staging.as_mut_slice().zeroize();
        if result.is_ok() {
            self.decrypt_ctx = ctx;
        }
        result.map_err(|_| CryptoError::OperationFailed(CryptoOperation::Decrypt))
    }
}

// ============================================================================
// AES-GCM
// ============================================================================

/// AES-GCM cipher implementation using OpenSSL.
struct AesGcm {
    aead: Aead,
}

impl std::fmt::Debug for AesGcm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AesGcm").finish_non_exhaustive()
    }
}

impl AesGcm {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != 16 && key.len() != 32 {
            return Err(CryptoError::InvalidAesGcmKeySize {
                actual: key.len().min(u16::MAX as usize) as u16,
            });
        }
        let cipher: fn() -> &'static CipherRef = if key.len() == 16 {
            openssl::cipher::Cipher::aes_128_gcm
        } else {
            openssl::cipher::Cipher::aes_256_gcm
        };
        Ok(Self {
            aead: Aead::new(cipher, key),
        })
    }
}

impl Cipher for AesGcm {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        self.aead.encrypt(plaintext, aad, nonce)
    }

    fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        self.aead.decrypt(ciphertext, aad, nonce)
    }
}

/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 cipher suite.
#[derive(Debug)]
struct Aes128GcmSha256;

impl SupportedDtls12CipherSuite for Aes128GcmSha256 {
    fn suite(&self) -> Dtls12CipherSuite {
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, 16, 4)
    }

    fn explicit_nonce_len(&self) -> usize {
        8
    }

    fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }
}

/// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 cipher suite.
#[derive(Debug)]
struct Aes256GcmSha384;

impl SupportedDtls12CipherSuite for Aes256GcmSha384 {
    fn suite(&self) -> Dtls12CipherSuite {
        Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, 32, 4)
    }

    fn explicit_nonce_len(&self) -> usize {
        8
    }

    fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }
}

/// Static instances of supported DTLS 1.2 cipher suites.
static AES_128_GCM_SHA256: Aes128GcmSha256 = Aes128GcmSha256;
static AES_256_GCM_SHA384: Aes256GcmSha384 = Aes256GcmSha384;

/// All supported DTLS 1.2 cipher suites.
pub(super) static ALL_CIPHER_SUITES: &[&dyn SupportedDtls12CipherSuite] =
    &[&AES_128_GCM_SHA256, &AES_256_GCM_SHA384];

/// TLS_AES_128_GCM_SHA256 cipher suite (TLS 1.3 / DTLS 1.3).
#[derive(Debug)]
struct Tls13Aes128GcmSha256;

impl SupportedDtls13CipherSuite for Tls13Aes128GcmSha256 {
    fn suite(&self) -> Dtls13CipherSuite {
        Dtls13CipherSuite::AES_128_GCM_SHA256
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_len(&self) -> usize {
        16 // AES-128
    }

    fn iv_len(&self) -> usize {
        12 // GCM IV
    }

    fn tag_len(&self) -> usize {
        16 // GCM tag
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        aes_ecb_encrypt(sn_key, sample)
    }
}

/// TLS_AES_256_GCM_SHA384 cipher suite (TLS 1.3 / DTLS 1.3).
#[derive(Debug)]
struct Tls13Aes256GcmSha384;

impl SupportedDtls13CipherSuite for Tls13Aes256GcmSha384 {
    fn suite(&self) -> Dtls13CipherSuite {
        Dtls13CipherSuite::AES_256_GCM_SHA384
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }

    fn key_len(&self) -> usize {
        32 // AES-256
    }

    fn iv_len(&self) -> usize {
        12 // GCM IV
    }

    fn tag_len(&self) -> usize {
        16 // GCM tag
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        aes_ecb_encrypt(sn_key, sample)
    }
}

/// Static instances of supported DTLS 1.3 cipher suites.
static TLS13_AES_128_GCM_SHA256: Tls13Aes128GcmSha256 = Tls13Aes128GcmSha256;
static TLS13_AES_256_GCM_SHA384: Tls13Aes256GcmSha384 = Tls13Aes256GcmSha384;

/// All supported DTLS 1.3 cipher suites.
pub(super) static ALL_DTLS13_CIPHER_SUITES: &[&dyn SupportedDtls13CipherSuite] = &[
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    #[cfg(not(any(feature = "fips140", osslconf = "OPENSSL_NO_CHACHA")))]
    &super::chacha20::TLS13_CHACHA20_POLY1305_SHA256,
];

/// AES-ECB single block encryption for record number protection.
fn aes_ecb_encrypt(key: &[u8], input: &[u8; 16]) -> [u8; 16] {
    let cipher = match key.len() {
        16 => openssl::cipher::Cipher::aes_128_ecb(),
        32 => openssl::cipher::Cipher::aes_256_ecb(),
        n => panic!("aes_ecb_encrypt: invalid AES key length {n} (expected 16 or 32)"),
    };

    let mut ctx = CipherCtx::new().expect("CipherCtx::new");
    ctx.encrypt_init(Some(cipher), Some(key), None)
        .expect("encrypt_init");
    ctx.set_padding(false);

    let mut output = [0u8; 32]; // Extra space for block cipher
    let count = ctx
        .cipher_update(input, Some(&mut output))
        .expect("cipher_update");
    let final_count = ctx
        .cipher_final(&mut output[count..])
        .expect("cipher_final");
    debug_assert_eq!(
        count + final_count,
        16,
        "AES-ECB should produce exactly one block"
    );

    let mut result = [0u8; 16];
    result.copy_from_slice(&output[..16]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use dimpl::crypto::Cipher;

    use crate::dimpl_provider::test_utils::hex_to_vec as hex;
    use foreign_types::ForeignType;

    #[test]
    fn aead_reuses_contexts_and_storage_across_records() {
        check_reused_aead(
            openssl::cipher::Cipher::aes_128_gcm,
            openssl::symm::Cipher::aes_128_gcm(),
            &[0x42; 16],
        );
        check_reused_aead(
            openssl::cipher::Cipher::aes_256_gcm,
            openssl::symm::Cipher::aes_256_gcm(),
            &[0x42; 32],
        );
        #[cfg(not(any(feature = "fips140", osslconf = "OPENSSL_NO_CHACHA")))]
        check_reused_aead(
            openssl::cipher::Cipher::chacha20_poly1305,
            openssl::symm::Cipher::chacha20_poly1305(),
            &[0x42; 32],
        );
    }

    fn check_reused_aead(
        cipher: fn() -> &'static CipherRef,
        reference: openssl::symm::Cipher,
        key: &[u8],
    ) {
        let mut aead = Aead::new(cipher, key);
        let mut encrypt_ctx = std::ptr::null_mut();
        let mut decrypt_ctx = std::ptr::null_mut();
        let mut staging = std::ptr::null();
        for (index, size) in [2048, 0, 1, 16, 1200, 3, 0].into_iter().enumerate() {
            let nonce = Nonce([index as u8; 12]);
            let aad = Aad([index as u8; 13].into());
            let plaintext = vec![index as u8; size];
            let mut tag = [0; AEAD_TAG_LEN];
            let mut expected = openssl::symm::encrypt_aead(
                reference,
                key,
                Some(&nonce),
                &aad,
                &plaintext,
                &mut tag,
            )
            .unwrap();
            expected.extend_from_slice(&tag);
            let mut buf = Buf::new();
            buf.extend_from_slice(&plaintext);
            aead.encrypt(&mut buf, aad.clone(), nonce).unwrap();
            assert_eq!(buf.as_ref(), expected);
            let mut backing = expected;
            let mut ciphertext = TmpBuf::new(&mut backing);
            aead.decrypt(&mut ciphertext, aad, nonce).unwrap();
            assert_eq!(ciphertext.as_ref(), plaintext);
            assert!(aead.staging.iter().all(|&b| b == 0));
            let current_encrypt = aead.encrypt_ctx.as_ref().unwrap().as_ptr();
            let current_decrypt = aead.decrypt_ctx.as_ref().unwrap().as_ptr();
            let current_staging = aead.staging.as_ptr();
            if index != 0 {
                assert_eq!(current_encrypt, encrypt_ctx);
                assert_eq!(current_decrypt, decrypt_ctx);
                assert_eq!(current_staging, staging);
            }
            encrypt_ctx = current_encrypt;
            decrypt_ctx = current_decrypt;
            staging = current_staging;
        }

        let nonce = Nonce([0xff; 12]);
        let aad = Aad([0x33; 13].into());
        let mut record = Buf::new();
        record.extend_from_slice(b"must remain hidden until authentication");
        aead.encrypt(&mut record, aad.clone(), nonce).unwrap();
        for tamper in 0..4 {
            let mut invalid = record.as_ref().to_vec();
            let mut bad_aad = aad.clone();
            let mut bad_nonce = nonce;
            match tamper {
                0 => *invalid.last_mut().unwrap() ^= 1,
                1 => invalid[0] ^= 1,
                2 => bad_aad = Aad([0x34; 13].into()),
                _ => bad_nonce = Nonce([0xfe; 12]),
            }
            let saved = invalid.clone();
            let mut ciphertext = TmpBuf::new(&mut invalid);
            assert!(aead.decrypt(&mut ciphertext, bad_aad, bad_nonce).is_err());
            assert_eq!(ciphertext.as_ref(), saved);
            assert!(aead.decrypt_ctx.is_none());
            assert_eq!(aead.encrypt_ctx.as_ref().unwrap().as_ptr(), encrypt_ctx);
            assert!(aead.staging.iter().all(|&b| b == 0));
            let mut valid = record.as_ref().to_vec();
            let mut ciphertext = TmpBuf::new(&mut valid);
            aead.decrypt(&mut ciphertext, aad.clone(), nonce).unwrap();
            assert_eq!(
                ciphertext.as_ref(),
                b"must remain hidden until authentication"
            );
            assert!(aead.staging.iter().all(|&b| b == 0));
        }
        let retained_ctx = aead.decrypt_ctx.as_ref().unwrap().as_ptr();
        let mut short = [0x55; AEAD_TAG_LEN - 1];
        let mut ciphertext = TmpBuf::new(&mut short);
        assert!(aead.decrypt(&mut ciphertext, aad, nonce).is_err());
        assert_eq!(ciphertext.as_ref(), [0x55; AEAD_TAG_LEN - 1]);
        assert_eq!(aead.decrypt_ctx.as_ref().unwrap().as_ptr(), retained_ctx);
    }

    #[test]
    fn aes128_gcm_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 16];
        let nonce = Nonce([0x01u8; 12]);
        let plaintext = b"hello world, this is a test message for AES-GCM";

        let mut cipher = AesGcm::new(&key).unwrap();

        // Encrypt
        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();

        // Ciphertext should be plaintext_len + 16 (tag)
        assert_eq!(buf.len(), plaintext.len() + AEAD_TAG_LEN);
        // Should differ from plaintext
        assert_ne!(&buf.as_ref()[..plaintext.len()], &plaintext[..]);

        // Decrypt
        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.as_ref(), plaintext);
    }

    #[test]
    fn aes256_gcm_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = Nonce([0x02u8; 12]);
        let plaintext = b"AES-256-GCM test";

        let mut cipher = AesGcm::new(&key).unwrap();

        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();

        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.as_ref(), plaintext);
    }

    #[test]
    fn aes_gcm_wrong_key_fails_decrypt() {
        let key1 = [0x42u8; 16];
        let key2 = [0x43u8; 16];
        let nonce = Nonce([0x01u8; 12]);
        let plaintext = b"secret";

        let mut cipher1 = AesGcm::new(&key1).unwrap();
        let mut cipher2 = AesGcm::new(&key2).unwrap();

        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher1
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();

        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        assert!(
            cipher2
                .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
                .is_err()
        );
    }

    #[test]
    fn aes_gcm_invalid_key_size_rejected() {
        assert!(AesGcm::new(&[0u8; 15]).is_err());
        assert!(AesGcm::new(&[0u8; 24]).is_err());
        assert!(AesGcm::new(&[0u8; 16]).is_ok());
        assert!(AesGcm::new(&[0u8; 32]).is_ok());
    }

    #[test]
    fn aes_ecb_encrypt_deterministic() {
        let key = [0u8; 16];
        let input = [0u8; 16];
        let result = aes_ecb_encrypt(&key, &input);
        assert_eq!(result.len(), 16);
        // Different input produces different output
        let input2 = [0x01u8; 16];
        let result2 = aes_ecb_encrypt(&key, &input2);
        assert_ne!(result, result2);
    }

    /// Same test for AES-GCM: AAD tamper detected.
    #[test]
    fn aes_gcm_aad_tamper_detected() {
        let key = [0x42u8; 16];
        let nonce = Nonce([0x01u8; 12]);
        let plaintext = b"authenticated data test";

        let mut cipher = AesGcm::new(&key).unwrap();

        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt(&mut buf, Aad([0x00u8; 13].into()), nonce)
            .unwrap();

        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        assert!(
            cipher
                .decrypt(&mut tmp, Aad([0x01u8; 13].into()), nonce)
                .is_err()
        );
    }

    /// Same test for AES-GCM: wrong nonce fails.
    #[test]
    fn aes_gcm_wrong_nonce_fails() {
        let key = [0x42u8; 16];
        let nonce1 = Nonce([0x01u8; 12]);
        let nonce2 = Nonce([0x02u8; 12]);
        let plaintext = b"nonce test";

        let mut cipher = AesGcm::new(&key).unwrap();

        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce1)
            .unwrap();

        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        assert!(
            cipher
                .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce2)
                .is_err()
        );
    }

    /// AES-GCM tag corruption should fail decrypt.
    #[test]
    fn aes_gcm_tag_corruption_detected() {
        let key = [0x42u8; 16];
        let nonce = Nonce([0x01u8; 12]);
        let plaintext = b"tag test";

        let mut cipher = AesGcm::new(&key).unwrap();

        let mut buf = Buf::new();
        buf.extend_from_slice(plaintext);
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();

        let mut backing = buf.as_ref().to_vec();
        let last = backing.len() - 1;
        backing[last] ^= 0x01;
        let mut tmp = TmpBuf::new(&mut backing);
        assert!(
            cipher
                .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
                .is_err()
        );
    }

    /// AES-GCM empty plaintext roundtrip.
    #[test]
    fn aes_gcm_empty_plaintext() {
        let key = [0x42u8; 16];
        let nonce = Nonce([0x01u8; 12]);

        let mut cipher = AesGcm::new(&key).unwrap();

        let mut buf = Buf::new();
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(buf.len(), AEAD_TAG_LEN);

        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.len(), 0);
    }

    /// AES-ECB known-answer test (NIST FIPS 197 Appendix B).
    #[test]
    fn aes_ecb_nist_fips197_appendix_b() {
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let input: [u8; 16] = hex("3243f6a8885a308d313198a2e0370734").try_into().unwrap();
        let expected = hex("3925841d02dc09fbdc118597196a0b32");

        let result = aes_ecb_encrypt(&key, &input);
        assert_eq!(&result[..], &expected[..]);
    }

    /// SN encryption for DTLS 1.3 cipher suites should be deterministic.
    #[test]
    fn tls13_cipher_suites_encrypt_sn_deterministic() {
        let sn_key = [0x42u8; 16];
        let sample: [u8; 16] = [0x01u8; 16];

        let result_128 = TLS13_AES_128_GCM_SHA256.encrypt_sn(&sn_key, &sample);
        let result_128b = TLS13_AES_128_GCM_SHA256.encrypt_sn(&sn_key, &sample);
        assert_eq!(result_128, result_128b);
    }

    /// Verify DTLS 1.3 AES suite metadata.
    #[test]
    fn tls13_aes128_suite_metadata() {
        assert_eq!(
            TLS13_AES_128_GCM_SHA256.suite(),
            Dtls13CipherSuite::AES_128_GCM_SHA256
        );
        assert_eq!(
            TLS13_AES_128_GCM_SHA256.hash_algorithm(),
            HashAlgorithm::SHA256
        );
        assert_eq!(TLS13_AES_128_GCM_SHA256.key_len(), 16);
        assert_eq!(TLS13_AES_128_GCM_SHA256.iv_len(), 12);
        assert_eq!(TLS13_AES_128_GCM_SHA256.tag_len(), 16);
    }

    #[test]
    fn tls13_aes256_suite_metadata() {
        assert_eq!(
            TLS13_AES_256_GCM_SHA384.suite(),
            Dtls13CipherSuite::AES_256_GCM_SHA384
        );
        assert_eq!(
            TLS13_AES_256_GCM_SHA384.hash_algorithm(),
            HashAlgorithm::SHA384
        );
        assert_eq!(TLS13_AES_256_GCM_SHA384.key_len(), 32);
        assert_eq!(TLS13_AES_256_GCM_SHA384.iv_len(), 12);
        assert_eq!(TLS13_AES_256_GCM_SHA384.tag_len(), 16);
    }

    /// All DTLS 1.3 suites in the static list should have distinct ids.
    #[test]
    fn all_dtls13_suites_unique() {
        let suites: Vec<_> = ALL_DTLS13_CIPHER_SUITES.iter().map(|s| s.suite()).collect();
        for (i, a) in suites.iter().enumerate() {
            for b in &suites[i + 1..] {
                assert_ne!(a, b, "duplicate DTLS 1.3 cipher suite");
            }
        }
    }

    /// All DTLS 1.2 suites in the static list should have distinct ids.
    #[test]
    fn all_dtls12_suites_unique() {
        let suites: Vec<_> = ALL_CIPHER_SUITES.iter().map(|s| s.suite()).collect();
        for (i, a) in suites.iter().enumerate() {
            for b in &suites[i + 1..] {
                assert_ne!(a, b, "duplicate DTLS 1.2 cipher suite");
            }
        }
    }

    /// Verify DTLS 1.2 AES-128-GCM-SHA256 suite metadata.
    #[test]
    fn dtls12_aes128_suite_metadata() {
        assert_eq!(
            AES_128_GCM_SHA256.suite(),
            Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
        );
        assert_eq!(AES_128_GCM_SHA256.hash_algorithm(), HashAlgorithm::SHA256);
        assert_eq!(AES_128_GCM_SHA256.key_lengths(), (0, 16, 4));
    }

    /// Verify DTLS 1.2 AES-256-GCM-SHA384 suite metadata.
    #[test]
    fn dtls12_aes256_suite_metadata() {
        assert_eq!(
            AES_256_GCM_SHA384.suite(),
            Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384
        );
        assert_eq!(AES_256_GCM_SHA384.hash_algorithm(), HashAlgorithm::SHA384);
        assert_eq!(AES_256_GCM_SHA384.key_lengths(), (0, 32, 4));
    }

    /// AES-256 encrypt_sn should be deterministic.
    #[test]
    fn tls13_aes256_encrypt_sn_deterministic() {
        let sn_key = [0x42u8; 32];
        let sample: [u8; 16] = [0x01u8; 16];
        let result = TLS13_AES_256_GCM_SHA384.encrypt_sn(&sn_key, &sample);
        let result_b = TLS13_AES_256_GCM_SHA384.encrypt_sn(&sn_key, &sample);
        assert_eq!(result, result_b);
    }

    /// Exercise create_cipher factory for DTLS 1.2 suites.
    #[test]
    fn dtls12_create_cipher_roundtrip() {
        let nonce = Nonce([0x01u8; 12]);

        // AES-128-GCM via factory
        let mut cipher = AES_128_GCM_SHA256.create_cipher(&[0x42u8; 16]).unwrap();
        let mut buf = Buf::new();
        buf.extend_from_slice(b"factory test");
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();
        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.as_ref(), b"factory test");

        // AES-256-GCM via factory
        let mut cipher = AES_256_GCM_SHA384.create_cipher(&[0x42u8; 32]).unwrap();
        let mut buf = Buf::new();
        buf.extend_from_slice(b"factory test 256");
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();
        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.as_ref(), b"factory test 256");
    }

    /// Exercise create_cipher factory for DTLS 1.3 suites.
    #[test]
    fn dtls13_create_cipher_roundtrip() {
        let nonce = Nonce([0x01u8; 12]);

        // AES-128-GCM via factory
        let mut cipher = TLS13_AES_128_GCM_SHA256
            .create_cipher(&[0x42u8; 16])
            .unwrap();
        let mut buf = Buf::new();
        buf.extend_from_slice(b"dtls13 factory");
        cipher
            .encrypt(&mut buf, Aad([0u8; 13].into()), nonce)
            .unwrap();
        let mut backing = buf.as_ref().to_vec();
        let mut tmp = TmpBuf::new(&mut backing);
        cipher
            .decrypt(&mut tmp, Aad([0u8; 13].into()), nonce)
            .unwrap();
        assert_eq!(tmp.as_ref(), b"dtls13 factory");
    }
}
