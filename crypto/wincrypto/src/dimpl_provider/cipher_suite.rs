//! Cipher suite implementations using Windows CNG AES-GCM.

use std::cell::RefCell;
use std::ptr::{addr_of, write_volatile};
use std::sync::OnceLock;

use dimpl::crypto::SupportedDtls12CipherSuite;
use dimpl::crypto::SupportedDtls13CipherSuite;
use dimpl::crypto::{Aad, Cipher, Dtls12CipherSuite, HashAlgorithm, Nonce};
use dimpl::crypto::{Buf, Dtls13CipherSuite, TmpBuf};
use dimpl::{CryptoError, CryptoOperation};

use windows::Win32::Security::Cryptography::BCRYPT_AES_ECB_ALG_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_AES_GCM_ALG_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO;
use windows::Win32::Security::Cryptography::BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
use windows::Win32::Security::Cryptography::BCRYPT_FLAGS;
use windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::BCryptDecrypt;
use windows::Win32::Security::Cryptography::BCryptEncrypt;
use windows::Win32::Security::Cryptography::BCryptGenerateSymmetricKey;
use windows::core::Owned;

use crate::WinCryptoError;

const AES_GCM_TAG_LEN: usize = 16;

pub(super) fn cipher_suites() -> &'static [&'static dyn SupportedDtls12CipherSuite] {
    static AVAILABLE: OnceLock<Vec<&'static dyn SupportedDtls12CipherSuite>> = OnceLock::new();
    AVAILABLE.get_or_init(|| filter_suites(ALL_CIPHER_SUITES, check_dtls12_suite))
}

fn filter_suites<T: ?Sized>(
    suites: &[&'static T],
    mut check: impl FnMut(&'static T) -> Result<(), CryptoError>,
) -> Vec<&'static T> {
    suites
        .iter()
        .copied()
        .filter(|suite| check(suite).is_ok())
        .collect()
}

fn check_dtls12_suite(suite: &dyn SupportedDtls12CipherSuite) -> Result<(), CryptoError> {
    check_hash(suite.hash_algorithm())?;
    let key = vec![0; suite.key_lengths().1];
    check_aead(suite.create_cipher(&key)?)
}

fn check_hash(algorithm: HashAlgorithm) -> Result<(), CryptoError> {
    use dimpl::crypto::HmacProvider;

    super::hash::check_hash(algorithm)
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputeHmac))?;
    super::hmac::HMAC_PROVIDER.hmac(algorithm, b"key", b"probe", &mut [0; 64])?;
    Ok(())
}

fn check_aead(mut cipher: Box<dyn Cipher>) -> Result<(), CryptoError> {
    let mut buf = Buf::new();
    buf.extend_from_slice(b"probe");
    cipher.encrypt(&mut buf, Aad([0; 13].into()), Nonce([0; 12]))?;
    let mut bytes = buf.as_ref().to_vec();
    let mut plaintext = TmpBuf::new(&mut bytes);
    cipher.decrypt(&mut plaintext, Aad([0; 13].into()), Nonce([0; 12]))?;
    if plaintext.as_ref() != b"probe" {
        return Err(CryptoError::OperationFailed(CryptoOperation::Decrypt));
    }
    Ok(())
}

pub(super) fn dtls13_cipher_suites() -> &'static [&'static dyn SupportedDtls13CipherSuite] {
    static AVAILABLE: OnceLock<Vec<&'static dyn SupportedDtls13CipherSuite>> = OnceLock::new();
    AVAILABLE.get_or_init(|| filter_suites(ALL_DTLS13_CIPHER_SUITES, check_dtls13_suite))
}

fn check_dtls13_suite(suite: &dyn SupportedDtls13CipherSuite) -> Result<(), CryptoError> {
    check_hash(suite.hash_algorithm())?;
    let key = vec![0; suite.key_len()];
    check_aead(suite.create_cipher(&key)?)?;
    try_aes_ecb_encrypt(&key, &[0; 16])?;
    Ok(())
}

/// AES-GCM cipher implementation using Windows CNG.
struct AesGcm {
    key: Owned<BCRYPT_KEY_HANDLE>,
}

// SAFETY: `BCRYPT_KEY_HANDLE` is an opaque CNG handle documented by Microsoft
// Learn for the BCrypt APIs; this wrapper never dereferences it directly and
// only passes it back to those APIs.
// Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/
unsafe impl Send for AesGcm {}
unsafe impl Sync for AesGcm {}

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
        // SAFETY: Microsoft Learn documents `BCryptGenerateSymmetricKey` as
        // borrowing the caller-provided key bytes and output handle only for
        // the duration of the call; both outlive this block.
        // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratesymmetrickey
        let key_handle = unsafe {
            let mut key_handle = Owned::new(BCRYPT_KEY_HANDLE::default());
            WinCryptoError::from_ntstatus(BCryptGenerateSymmetricKey(
                BCRYPT_AES_GCM_ALG_HANDLE,
                &mut *key_handle,
                None,
                key,
                0,
            ))
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CreateCipher))?;
            key_handle
        };
        Ok(Self { key: key_handle })
    }
}

impl Cipher for AesGcm {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let plain_len = plaintext.len();
        let mut ciphertext = vec![0u8; plain_len];
        let mut tag = [0u8; AES_GCM_TAG_LEN];

        let auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            pbNonce: nonce.0.as_ptr() as *mut u8,
            cbNonce: nonce.0.len() as u32,
            pbAuthData: aad.0.as_ptr() as *mut u8,
            cbAuthData: aad.0.len() as u32,
            pbTag: tag.as_mut_ptr(),
            cbTag: AES_GCM_TAG_LEN as u32,
            ..Default::default()
        };

        let mut count = 0u32;
        // SAFETY: Microsoft Learn documents `BCryptEncrypt` as borrowing the
        // input, output, and authenticated-cipher-mode-info buffers for the
        // duration of the call; `auth_info` only points at data that outlives
        // this block.
        // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptencrypt
        unsafe {
            WinCryptoError::from_ntstatus(BCryptEncrypt(
                *self.key,
                Some(plaintext.as_ref()),
                Some(addr_of!(auth_info) as *const std::ffi::c_void),
                None,
                Some(&mut ciphertext),
                &mut count,
                BCRYPT_FLAGS(0),
            ))
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Encrypt))?;
        }

        plaintext.clear();
        plaintext.extend_from_slice(&ciphertext[..count as usize]);
        plaintext.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        if ciphertext.len() < AES_GCM_TAG_LEN {
            return Err(CryptoError::CiphertextTooShort {
                minimum: AES_GCM_TAG_LEN as u8,
                actual: ciphertext.len().min(u8::MAX as usize) as u8,
            });
        }

        let ct_len = ciphertext.len() - AES_GCM_TAG_LEN;
        // Split ciphertext and tag - we need to copy because we can't borrow twice.
        let ct_data: Vec<u8> = ciphertext.as_ref()[..ct_len].to_vec();
        let mut tag = [0u8; AES_GCM_TAG_LEN];
        tag.copy_from_slice(&ciphertext.as_ref()[ct_len..]);

        let mut plaintext = vec![0u8; ct_len];

        let auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            pbNonce: nonce.0.as_ptr() as *mut u8,
            cbNonce: nonce.0.len() as u32,
            pbAuthData: aad.0.as_ptr() as *mut u8,
            cbAuthData: aad.0.len() as u32,
            pbTag: tag.as_mut_ptr(),
            cbTag: AES_GCM_TAG_LEN as u32,
            ..Default::default()
        };

        let mut count = 0u32;
        // SAFETY: Microsoft Learn documents `BCryptDecrypt` as borrowing the
        // input, output, and authenticated-cipher-mode-info buffers for the
        // duration of the call; all referenced data outlives this block.
        // Docs: https://learn.microsoft.com/windows/win32/api/bcrypt/nf-bcrypt-bcryptdecrypt
        unsafe {
            WinCryptoError::from_ntstatus(BCryptDecrypt(
                *self.key,
                Some(&ct_data),
                Some(addr_of!(auth_info) as *const std::ffi::c_void),
                None,
                Some(&mut plaintext),
                &mut count,
                BCRYPT_FLAGS(0),
            ))
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Decrypt))?;
        }

        ciphertext.truncate(count as usize);
        ciphertext.as_mut()[..count as usize].copy_from_slice(&plaintext[..count as usize]);
        Ok(())
    }
}

// DTLS 1.2 cipher suites

/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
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
        16
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }
}

/// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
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
        16
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }
}

static AES_128_GCM_SHA256: Aes128GcmSha256 = Aes128GcmSha256;
static AES_256_GCM_SHA384: Aes256GcmSha384 = Aes256GcmSha384;

pub(super) static ALL_CIPHER_SUITES: &[&dyn SupportedDtls12CipherSuite] =
    &[&AES_256_GCM_SHA384, &AES_128_GCM_SHA256];

// DTLS 1.3 cipher suites

/// TLS_AES_128_GCM_SHA256 (DTLS 1.3)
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
        16
    }

    fn iv_len(&self) -> usize {
        12
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        aes_ecb_encrypt(sn_key, sample)
    }
}

/// TLS_AES_256_GCM_SHA384 (DTLS 1.3)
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
        32
    }

    fn iv_len(&self) -> usize {
        12
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(AesGcm::new(key)?))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        aes_ecb_encrypt(sn_key, sample)
    }
}

static TLS13_AES_128_GCM_SHA256: Tls13Aes128GcmSha256 = Tls13Aes128GcmSha256;
static TLS13_AES_256_GCM_SHA384: Tls13Aes256GcmSha384 = Tls13Aes256GcmSha384;

pub(super) static ALL_DTLS13_CIPHER_SUITES: &[&dyn SupportedDtls13CipherSuite] =
    &[&TLS13_AES_256_GCM_SHA384, &TLS13_AES_128_GCM_SHA256];

/// Key bytes wrapper that volatile-zeroes its contents on drop.
struct ZeroizingKey(Vec<u8>);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: `byte` is a valid, aligned, dereferenceable pointer into
            // our own Vec's heap buffer. `write_volatile` prevents the compiler
            // from eliding this zero-write.
            unsafe { write_volatile(byte, 0) };
        }
    }
}

impl ZeroizingKey {
    fn new(key: &[u8]) -> Self {
        Self(key.to_vec())
    }
}

impl PartialEq<[u8]> for ZeroizingKey {
    fn eq(&self, other: &[u8]) -> bool {
        self.0 == other
    }
}

// DTLS 1.3 record number protection (`encrypt_sn`) requires a single AES-ECB
// block encryption per packet. On other platforms this is cheap: Apple's
// `CCCrypt` and pure-Rust `aes` both accept raw key bytes and do the AES key
// expansion inline (~100 ns). Windows CNG, however, forces a two-step model:
//
//   1. `BCryptGenerateSymmetricKey` — allocate a kernel object, expand the key
//      schedule, return a `BCRYPT_KEY_HANDLE`.  (~5–20 µs)
//   2. `BCryptEncrypt` — encrypt using that handle.
//
// Creating and destroying a handle per packet is 100–400× slower than the
// inline approach. We want to cache the handle, but the dimpl trait that calls
// us is:
//
//   fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16];
//
// The implementor (`Tls13Aes128GcmSha256`) is a unit struct stored as a global
// `static`, shared across all connections. `&self` is immutable and the trait
// requires `Send + Sync`, so we cannot stash a `BCRYPT_KEY_HANDLE` inside
// `self` without a `Mutex` — which would serialize all DTLS traffic in the
// process through a single lock.
//
// `thread_local!` sidesteps both problems:
//   • No lock — each OS thread has its own small LRU cache (capacity 4).
//   • No mutation of `self` — the cache lives outside the trait object.
//   • Handles are cleaned up automatically when the thread exits.
//   • Key bytes are volatile-zeroed on eviction via `ZeroizingKey`.
//
// The `sn_key` is constant for a given DTLS epoch (usually the entire
// session), so the cache hit rate is effectively 100 % during steady state.
thread_local! {
    /// Cache for AES-ECB keys for DTLS 1.3 record number protection.
    static AES_ECB_KEY_CACHE: RefCell<
        Vec<(ZeroizingKey, Owned<BCRYPT_KEY_HANDLE>)>,
    > = RefCell::new(Vec::with_capacity(4));
}

fn aes_ecb_encrypt(key: &[u8], input: &[u8; 16]) -> [u8; 16] {
    try_aes_ecb_encrypt(key, input).expect("AES-ECB record number encryption")
}

fn try_aes_ecb_encrypt(key: &[u8], input: &[u8; 16]) -> Result<[u8; 16], CryptoError> {
    AES_ECB_KEY_CACHE.with(|cache_cell| {
        let mut cache = cache_cell.borrow_mut();

        // 1. Try to find in cache
        let cached_handle = if let Some(pos) = cache.iter().position(|(k, _)| k == key) {
            // Move to front (LRU)
            if pos > 0 {
                let item = cache.remove(pos);
                cache.insert(0, item);
            }
            Some(*cache[0].1)
        } else {
            None
        };

        if let Some(handle) = cached_handle {
            return do_aes_ecb_encrypt(handle, input);
        }

        // 2. Not found, generate new
        // SAFETY: Microsoft Learn documents `BCryptGenerateSymmetricKey`...
        let new_handle_owned = unsafe {
            let mut key_handle = Owned::new(BCRYPT_KEY_HANDLE::default());
            WinCryptoError::from_ntstatus(BCryptGenerateSymmetricKey(
                BCRYPT_AES_ECB_ALG_HANDLE,
                &mut *key_handle,
                None,
                key,
                0,
            ))
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CreateCipher))?;
            key_handle
        };

        let raw_handle = *new_handle_owned;

        // 3. Store in cache
        if cache.len() >= 4 {
            cache.pop();
        }
        cache.insert(0, (ZeroizingKey::new(key), new_handle_owned));

        do_aes_ecb_encrypt(raw_handle, input)
    })
}

fn do_aes_ecb_encrypt(
    key_handle: BCRYPT_KEY_HANDLE,
    input: &[u8; 16],
) -> Result<[u8; 16], CryptoError> {
    let mut output = [0u8; 16];
    let mut count = 0u32;
    unsafe {
        WinCryptoError::from_ntstatus(BCryptEncrypt(
            key_handle,
            Some(input),
            None,
            None,
            Some(&mut output),
            &mut count,
            BCRYPT_FLAGS(0),
        ))
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Encrypt))?;
    }
    if count != 16 {
        return Err(CryptoError::OperationFailed(CryptoOperation::Encrypt));
    }
    Ok(output)
}

#[cfg(test)]
mod availability_tests {
    use super::*;

    #[test]
    fn unavailable_dtls12_suites_are_removed_without_reordering() {
        let suites = filter_suites(ALL_CIPHER_SUITES, |_| Ok(()));
        let names: Vec<_> = suites.iter().map(|suite| suite.suite()).collect();
        assert_eq!(
            names,
            [
                Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
                Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
            ]
        );
        for unavailable in ALL_CIPHER_SUITES {
            let mut checked = Vec::new();
            let suites = filter_suites(ALL_CIPHER_SUITES, |suite| {
                checked.push(suite.suite());
                if suite.suite() == unavailable.suite() {
                    return Err(CryptoError::OperationFailed(CryptoOperation::Encrypt));
                }
                Ok(())
            });
            let expected: Vec<_> = names
                .iter()
                .copied()
                .filter(|name| *name != unavailable.suite())
                .collect();
            assert_eq!(
                suites.iter().map(|suite| suite.suite()).collect::<Vec<_>>(),
                expected
            );
            assert_eq!(checked, names);
        }
        assert!(
            filter_suites(ALL_CIPHER_SUITES, |_| Err(CryptoError::OperationFailed(
                CryptoOperation::Encrypt
            )))
            .is_empty()
        );
    }

    #[test]
    fn unavailable_dtls13_suites_are_removed_without_reordering() {
        let suites = filter_suites(ALL_DTLS13_CIPHER_SUITES, |_| Ok(()));
        let names: Vec<_> = suites.iter().map(|suite| suite.suite()).collect();
        assert_eq!(
            names,
            [
                Dtls13CipherSuite::AES_256_GCM_SHA384,
                Dtls13CipherSuite::AES_128_GCM_SHA256,
            ]
        );
        for unavailable in ALL_DTLS13_CIPHER_SUITES {
            let mut checked = Vec::new();
            let suites = filter_suites(ALL_DTLS13_CIPHER_SUITES, |suite| {
                checked.push(suite.suite());
                if suite.suite() == unavailable.suite() {
                    return Err(CryptoError::OperationFailed(CryptoOperation::Encrypt));
                }
                Ok(())
            });
            let expected: Vec<_> = names
                .iter()
                .copied()
                .filter(|name| *name != unavailable.suite())
                .collect();
            assert_eq!(
                suites.iter().map(|suite| suite.suite()).collect::<Vec<_>>(),
                expected
            );
            assert_eq!(checked, names);
        }
        assert!(
            filter_suites(ALL_DTLS13_CIPHER_SUITES, |_| Err(
                CryptoError::OperationFailed(CryptoOperation::Encrypt)
            ))
            .is_empty()
        );
    }

    #[test]
    fn cached_suites_support_runtime_operations() {
        let expected: Vec<_> = filter_suites(ALL_CIPHER_SUITES, check_dtls12_suite)
            .iter()
            .map(|suite| suite.suite())
            .collect();
        assert_eq!(
            cipher_suites()
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>(),
            expected
        );
        let expected: Vec<_> = filter_suites(ALL_DTLS13_CIPHER_SUITES, check_dtls13_suite)
            .iter()
            .map(|suite| suite.suite())
            .collect();
        assert_eq!(
            dtls13_cipher_suites()
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(std::ptr::eq(cipher_suites(), cipher_suites()));
        assert!(std::ptr::eq(dtls13_cipher_suites(), dtls13_cipher_suites()));
        for suite in cipher_suites() {
            check_dtls12_suite(*suite).unwrap();
        }
        for suite in dtls13_cipher_suites() {
            check_dtls13_suite(*suite).unwrap();
        }
    }

    #[test]
    fn record_number_probe_is_fallible_and_matches_aes_vector() {
        assert!(try_aes_ecb_encrypt(&[0; 15], &[0; 16]).is_err());
        let expected = [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        assert_eq!(try_aes_ecb_encrypt(&[0; 16], &[0; 16]).unwrap(), expected);
        assert_eq!(aes_ecb_encrypt(&[0; 16], &[0; 16]), expected);
    }
}
