//! Runtime availability of SRTP profiles offered by the dimpl backend.

use std::sync::OnceLock;

use dimpl::crypto::SrtpProfile;

use crate::{WinCryptoError, sys};

pub(crate) fn profiles() -> &'static [SrtpProfile] {
    static AVAILABLE: OnceLock<Vec<SrtpProfile>> = OnceLock::new();
    AVAILABLE.get_or_init(|| filter_profiles(check_profile))
}

fn filter_profiles(
    mut check: impl FnMut(SrtpProfile) -> Result<(), WinCryptoError>,
) -> Vec<SrtpProfile> {
    SrtpProfile::ALL
        .iter()
        .copied()
        .filter(|profile| check(*profile).is_ok())
        .collect()
}

fn check_profile(profile: SrtpProfile) -> Result<(), WinCryptoError> {
    let key_len = match profile {
        SrtpProfile::AES128_CM_SHA1_80 | SrtpProfile::AEAD_AES_128_GCM => 16,
        SrtpProfile::AEAD_AES_256_GCM => 32,
        _ => return Err("Unsupported SRTP profile".into()),
    };
    let key = vec![0; key_len];
    // SRTP derives session keys using AES-ECB even for GCM profiles.
    let deriver = sys::SrtpKey::create_aes_ecb_key(&key)?;
    let count = sys::srtp_aes_ecb_round(&deriver, &[0; 16], &mut [0; 32])?;
    if count != 32 {
        return Err("Unexpected SRTP key derivation length".into());
    }

    if profile == SrtpProfile::AES128_CM_SHA1_80 {
        return check_ctr_sha1(&key);
    }
    check_gcm(&key)
}

fn check_ctr_sha1(key: &[u8]) -> Result<(), WinCryptoError> {
    let cipher = sys::SrtpKey::create_aes_ctr_key(key)?;
    let iv = [0; 16];
    let input = [0x42; 16];
    let mut ciphertext = [0; 16];
    let count = sys::srtp_aes_128_cm(&cipher, &iv, &input, &mut ciphertext)?;
    if count != input.len() {
        return Err("Unexpected SRTP AES-CTR encryption length".into());
    }
    let mut plaintext = [0; 16];
    let count = sys::srtp_aes_128_cm(&cipher, &iv, &ciphertext, &mut plaintext)?;
    if count != input.len() || plaintext != input {
        return Err("SRTP AES-CTR roundtrip failed".into());
    }
    sys::sha1_hmac(key, &[b"SRTP probe"])?;
    Ok(())
}

fn check_gcm(key: &[u8]) -> Result<(), WinCryptoError> {
    let cipher = sys::SrtpKey::create_aes_gcm_key(key)?;
    let iv = [0; 12];
    let aad = [0; 12];
    let input = b"SRTP probe";
    let mut ciphertext = [0; 26];
    let count = sys::srtp_aead_aes_gcm_encrypt(&cipher, &iv, &aad, input, &mut ciphertext)?;
    if count != input.len() {
        return Err("Unexpected SRTP AES-GCM encryption length".into());
    }
    let mut plaintext = [0; 10];
    let count = sys::srtp_aead_aes_gcm_decrypt(&cipher, &iv, &[&aad], &ciphertext, &mut plaintext)?;
    if count != input.len() || &plaintext != input {
        return Err("SRTP AES-GCM roundtrip failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_profiles_are_removed_without_reordering() {
        for unavailable in SrtpProfile::ALL {
            let mut checked = Vec::new();
            let profiles = filter_profiles(|profile| {
                checked.push(profile);
                if profile == *unavailable {
                    return Err("Unavailable algorithm".into());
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
        assert!(filter_profiles(|_| Err("Unavailable algorithm".into())).is_empty());
    }

    #[test]
    fn cached_profiles_support_runtime_operations() {
        let expected = filter_profiles(check_profile);
        assert_eq!(profiles(), expected);
        assert!(std::ptr::eq(profiles(), profiles()));
        for profile in profiles() {
            check_profile(*profile).unwrap();
        }
    }
}
