//! Multipart HMAC shared by STUN and dimpl.

use str0m_proto::crypto::CryptoError;

pub(crate) fn hmac(
    hash: HmacHash,
    key: &[u8],
    payloads: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, CryptoError> {
    let expected = hash.output_len();
    if output.len() < expected {
        return Err(CryptoError::Other("HMAC output buffer too small".into()));
    }

    let mut mac = [0; MAX_HMAC_LEN];
    #[cfg(ossl300)]
    let written = evp_hmac(hash, key, payloads, &mut mac[..expected])?;
    #[cfg(not(ossl300))]
    let written = legacy_hmac(hash, key, payloads, &mut mac[..expected])?;
    if written != expected {
        return Err(CryptoError::Other(format!(
            "Unexpected HMAC output length: {written}, expected {expected}"
        )));
    }
    output[..expected].copy_from_slice(&mac[..expected]);
    Ok(expected)
}

#[derive(Clone, Copy)]
pub(crate) enum HmacHash {
    Sha1,
    #[cfg(feature = "dimpl")]
    Sha256,
    #[cfg(feature = "dimpl")]
    Sha384,
}

impl HmacHash {
    const fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            #[cfg(feature = "dimpl")]
            Self::Sha256 => 32,
            #[cfg(feature = "dimpl")]
            Self::Sha384 => 48,
        }
    }

    #[cfg(ossl300)]
    const fn digest_name(self) -> &'static std::ffi::CStr {
        match self {
            Self::Sha1 => c"SHA1",
            #[cfg(feature = "dimpl")]
            Self::Sha256 => c"SHA256",
            #[cfg(feature = "dimpl")]
            Self::Sha384 => c"SHA384",
        }
    }

    #[cfg(any(not(ossl300), test))]
    fn message_digest(self) -> openssl::hash::MessageDigest {
        match self {
            Self::Sha1 => openssl::hash::MessageDigest::sha1(),
            #[cfg(feature = "dimpl")]
            Self::Sha256 => openssl::hash::MessageDigest::sha256(),
            #[cfg(feature = "dimpl")]
            Self::Sha384 => openssl::hash::MessageDigest::sha384(),
        }
    }
}

const MAX_HMAC_LEN: usize = 384 / 8;

#[cfg(ossl300)]
fn evp_hmac(
    hash: HmacHash,
    key: &[u8],
    payloads: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, openssl::error::ErrorStack> {
    use std::ptr::{NonNull, null, null_mut};

    use openssl::error::ErrorStack;

    openssl::init();
    // Fetch per call to respect the current thread-default library context,
    // active providers and default properties. No keys or algorithms are cached.
    let algorithm = unsafe { openssl_sys::EVP_MAC_fetch(null_mut(), c"HMAC".as_ptr(), null()) };
    let algorithm = Mac(NonNull::new(algorithm).ok_or_else(ErrorStack::get)?);
    let context = unsafe { openssl_sys::EVP_MAC_CTX_new(algorithm.0.as_ptr()) };
    let context = MacContext(NonNull::new(context).ok_or_else(ErrorStack::get)?);

    let name = hash.digest_name().to_bytes_with_nul();
    let mut digest_name = [0; MAX_DIGEST_NAME_LEN];
    digest_name[..name.len()].copy_from_slice(name);
    // OpenSSL consumes these borrowed parameters synchronously during init.
    let params = unsafe {
        [
            OSSL_PARAM_construct_utf8_string(
                c"digest".as_ptr(),
                digest_name.as_mut_ptr().cast(),
                0,
            ),
            openssl_sys::OSSL_PARAM_construct_end(),
        ]
    };
    check_mac_result(unsafe {
        openssl_sys::EVP_MAC_init(context.0.as_ptr(), key.as_ptr(), key.len(), params.as_ptr())
    })?;
    for payload in payloads {
        check_mac_result(unsafe {
            openssl_sys::EVP_MAC_update(context.0.as_ptr(), payload.as_ptr(), payload.len())
        })?;
    }
    let mut written = 0;
    check_mac_result(unsafe {
        openssl_sys::EVP_MAC_final(
            context.0.as_ptr(),
            output.as_mut_ptr(),
            &mut written,
            output.len(),
        )
    })?;
    Ok(written)
}

#[cfg(ossl300)]
struct Mac(std::ptr::NonNull<openssl_sys::EVP_MAC>);

#[cfg(ossl300)]
impl Drop for Mac {
    fn drop(&mut self) {
        // SAFETY: Owns exactly one fetched algorithm reference.
        unsafe { openssl_sys::EVP_MAC_free(self.0.as_ptr()) };
    }
}

#[cfg(ossl300)]
struct MacContext(std::ptr::NonNull<openssl_sys::EVP_MAC_CTX>);

#[cfg(ossl300)]
impl Drop for MacContext {
    fn drop(&mut self) {
        // SAFETY: Owns the call-local context; free also clears its key material.
        unsafe { openssl_sys::EVP_MAC_CTX_free(self.0.as_ptr()) };
    }
}

#[cfg(ossl300)]
const MAX_DIGEST_NAME_LEN: usize = c"SHA384".to_bytes_with_nul().len();

// openssl-sys exposes OSSL_PARAM but not this typed constructor.
#[cfg(ossl300)]
unsafe extern "C" {
    fn OSSL_PARAM_construct_utf8_string(
        key: *const std::ffi::c_char,
        buf: *mut std::ffi::c_char,
        bsize: usize,
    ) -> openssl_sys::OSSL_PARAM;
}

#[cfg(ossl300)]
fn check_mac_result(result: i32) -> Result<(), openssl::error::ErrorStack> {
    if result <= 0 {
        return Err(openssl::error::ErrorStack::get());
    }
    Ok(())
}

#[cfg(any(not(ossl300), test))]
fn legacy_hmac(
    hash: HmacHash,
    key: &[u8],
    payloads: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, openssl::error::ErrorStack> {
    // Legacy PKey HMAC can reject an empty key. A single zero byte has the
    // same HMAC block padding as an empty key for all supported digests.
    let key = if key.is_empty() { b"\0" } else { key };
    let key = openssl::pkey::PKey::hmac(key)?;
    let mut signer = openssl::sign::Signer::new(hash.message_digest(), &key)?;
    for payload in payloads {
        signer.update(payload)?;
    }
    signer.sign(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_hmac_matches_legacy_and_preserves_output_bounds() {
        let algorithms = [
            HmacHash::Sha1,
            #[cfg(feature = "dimpl")]
            HmacHash::Sha256,
            #[cfg(feature = "dimpl")]
            HmacHash::Sha384,
        ];
        for hash in algorithms {
            for key in [b"".as_slice(), b"key", &[0x42; 256]] {
                for payloads in [
                    &[][..],
                    &[b"".as_slice()][..],
                    &[b"first".as_slice(), b"", b"second"][..],
                ] {
                    let mut expected = [0; MAX_HMAC_LEN];
                    let length = legacy_hmac(hash, key, payloads, &mut expected).unwrap();
                    let mut output = [0xa5; MAX_HMAC_LEN + 1];
                    assert_eq!(hmac(hash, key, payloads, &mut output).unwrap(), length);
                    assert_eq!(output[..length], expected[..length]);
                    assert!(output[length..].iter().all(|&b| b == 0xa5));
                    for size in [0, length - 1] {
                        output.fill(0xa5);
                        assert!(hmac(hash, key, payloads, &mut output[..size]).is_err());
                        assert!(output.iter().all(|&b| b == 0xa5));
                    }
                }
            }
        }
    }
}
