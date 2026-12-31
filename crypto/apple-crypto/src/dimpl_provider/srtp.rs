//! Runtime availability of SRTP profiles offered by the Apple backend.

use std::sync::OnceLock;

use dimpl::crypto::SrtpProfile;

pub(crate) fn profiles() -> &'static [SrtpProfile] {
    static AVAILABLE: OnceLock<Vec<SrtpProfile>> = OnceLock::new();
    AVAILABLE
        .get_or_init(|| super::availability::filter(SrtpProfile::ALL, crate::srtp::check_profile))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dimpl::{CryptoError, CryptoOperation};

    #[test]
    fn profiles_work_and_preserve_preference_order() {
        assert_eq!(profiles(), SrtpProfile::ALL);
        for profile in profiles() {
            crate::srtp::check_profile(*profile).unwrap();
        }
    }

    #[test]
    fn unavailable_profiles_preserve_other_offers() {
        for unavailable in SrtpProfile::ALL {
            let profiles = super::super::availability::filter(SrtpProfile::ALL, |profile| {
                if profile == *unavailable {
                    return Err(CryptoError::OperationFailed(CryptoOperation::CreateCipher));
                }
                Ok(())
            });
            let expected: Vec<_> = SrtpProfile::ALL
                .iter()
                .copied()
                .filter(|profile| profile != unavailable)
                .collect();
            assert_eq!(profiles, expected);
        }
    }
}
