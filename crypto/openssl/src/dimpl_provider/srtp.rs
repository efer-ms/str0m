//! Runtime availability of SRTP profiles offered by the dimpl backend.

use std::sync::OnceLock;

use dimpl::crypto::{Aad, Buf, Nonce, SrtpProfile, TmpBuf};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Crypter, Mode};
use str0m_proto::crypto::CryptoError;

pub(crate) fn profiles() -> &'static [SrtpProfile] {
    static AVAILABLE: OnceLock<Vec<SrtpProfile>> = OnceLock::new();
    AVAILABLE.get_or_init(|| filter_profiles(check_profile))
}

fn filter_profiles(
    mut check: impl FnMut(SrtpProfile) -> Result<(), CryptoError>,
) -> Vec<SrtpProfile> {
    SrtpProfile::ALL
        .iter()
        .copied()
        .filter(|profile| match check(*profile) {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(?profile, %error, "OpenSSL SRTP profile unavailable");
                false
            }
        })
        .collect()
}

fn check_profile(profile: SrtpProfile) -> Result<(), CryptoError> {
    let (key_len, ecb) = match profile {
        SrtpProfile::AES128_CM_SHA1_80 | SrtpProfile::AEAD_AES_128_GCM => {
            (16, openssl::symm::Cipher::aes_128_ecb())
        }
        SrtpProfile::AEAD_AES_256_GCM => (32, openssl::symm::Cipher::aes_256_ecb()),
        _ => {
            return Err(CryptoError::Other(format!(
                "Unsupported SRTP profile: {profile}"
            )));
        }
    };
    let key = vec![0; key_len];
    // SRTP derives session keys using AES-ECB even for GCM profiles.
    let mut deriver = Crypter::new(ecb, Mode::Encrypt, &key, None)?;
    let mut output = [0; 48];
    let count = deriver.update(&[0; 16], &mut output)?;
    let rest = deriver.finalize(&mut output[count..])?;
    if count + rest != 32 {
        return Err(CryptoError::Other(
            "Unexpected SRTP key derivation length".into(),
        ));
    }

    if profile == SrtpProfile::AES128_CM_SHA1_80 {
        return check_ctr_sha1(&key);
    }
    let cipher = if key_len == 16 {
        Cipher::aes_128_gcm()
    } else {
        Cipher::aes_256_gcm()
    };
    let mut buf = Buf::new();
    buf.extend_from_slice(b"SRTP probe");
    super::cipher_suite::aead_encrypt(
        cipher,
        &key,
        &mut buf,
        Aad([0; 13].into()),
        Nonce([0; 12]),
        16,
    )
    .map_err(|error| CryptoError::Other(format!("SRTP encryption probe failed: {error}")))?;
    let mut bytes = buf.as_ref().to_vec();
    let mut plaintext = TmpBuf::new(&mut bytes);
    super::cipher_suite::aead_decrypt(
        cipher,
        &key,
        &mut plaintext,
        Aad([0; 13].into()),
        Nonce([0; 12]),
        16,
    )
    .map_err(|error| CryptoError::Other(format!("SRTP decryption probe failed: {error}")))?;
    if plaintext.as_ref() != b"SRTP probe" {
        return Err(CryptoError::Other(
            "SRTP encryption roundtrip failed".into(),
        ));
    }
    Ok(())
}

fn check_ctr_sha1(key: &[u8]) -> Result<(), CryptoError> {
    let mut encrypt = CipherCtx::new()?;
    encrypt.encrypt_init(Some(Cipher::aes_128_ctr()), Some(key), None)?;
    let mut decrypt = CipherCtx::new()?;
    decrypt.decrypt_init(Some(Cipher::aes_128_ctr()), Some(key), None)?;
    let iv = [0; 16];
    let input = [0x42; 16];
    let mut ciphertext = [0; 32];
    encrypt.encrypt_init(None, None, Some(&iv))?;
    let count = encrypt.cipher_update(&input, Some(&mut ciphertext))?;
    let len = count + encrypt.cipher_final(&mut ciphertext[count..])?;
    let mut plaintext = [0; 32];
    decrypt.decrypt_init(None, None, Some(&iv))?;
    let count = decrypt.cipher_update(&ciphertext[..len], Some(&mut plaintext))?;
    let len = count + decrypt.cipher_final(&mut plaintext[count..])?;
    if plaintext[..len] != input {
        return Err(CryptoError::Other("SRTP AES-CTR roundtrip failed".into()));
    }
    check_sha1_hmac(key)?;
    Ok(())
}

fn check_sha1_hmac(key: &[u8]) -> Result<(), ErrorStack> {
    let key = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
    signer.update(b"SRTP probe")?;
    signer.sign(&mut [0; 20])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_profiles_preserve_preference_order() {
        assert_eq!(profiles(), SrtpProfile::ALL);
        for profile in profiles() {
            check_profile(*profile).unwrap();
        }
    }

    #[test]
    fn unavailable_profile_does_not_remove_other_profiles() {
        for unavailable in SrtpProfile::ALL {
            let mut checked = Vec::new();
            let profiles = filter_profiles(|profile| {
                checked.push(profile);
                if profile == *unavailable {
                    return Err(CryptoError::Other("Unavailable algorithm".into()));
                }
                Ok(())
            });
            let expected: Vec<_> = SrtpProfile::ALL
                .iter()
                .copied()
                .filter(|profile| profile != unavailable)
                .collect();
            assert_eq!(profiles, expected);
            assert_eq!(checked, SrtpProfile::ALL);
        }
    }
}
