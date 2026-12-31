use dimpl::CryptoError;

pub(super) fn filter<T: Copy + std::fmt::Debug>(
    candidates: &[T],
    mut check: impl FnMut(T) -> Result<(), CryptoError>,
) -> Vec<T> {
    candidates
        .iter()
        .copied()
        .filter(|candidate| match check(*candidate) {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(?candidate, %error, "Apple crypto algorithm unavailable");
                false
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dimpl::CryptoOperation;

    #[test]
    fn failures_preserve_other_candidates_and_preference_order() {
        for unavailable in [256, 128, 0] {
            let mut checked = Vec::new();
            let result = filter(&[256, 128], |candidate| {
                checked.push(candidate);
                if candidate == unavailable {
                    return Err(CryptoError::OperationFailed(CryptoOperation::CreateCipher));
                }
                Ok(())
            });
            let expected: Vec<_> = [256, 128]
                .into_iter()
                .filter(|candidate| *candidate != unavailable)
                .collect();
            assert_eq!(result, expected);
            assert_eq!(checked, [256, 128]);
        }
        assert!(
            filter(&[256, 128], |_| {
                Err(CryptoError::OperationFailed(CryptoOperation::CreateCipher))
            })
            .is_empty()
        );
    }
}
