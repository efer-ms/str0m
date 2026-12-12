//! X25519MLKEM768 key exchange using OpenSSL 3.5 or later.

use dimpl::crypto::{ActiveKeyExchange, Buf, NamedGroup, SupportedKxGroup};
use dimpl::{CryptoError, CryptoOperation};
use foreign_types::ForeignTypeRef;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

use super::x25519::KX_GROUP_X25519;

pub(super) static KX_GROUP_X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

#[derive(Debug)]
pub(super) struct X25519MlKem768;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const SECRET_LEN: usize = 32;
const X25519_LEN: usize = 32;

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let mut seed = Zeroizing::new([0; 64]);
        openssl::rand::rand_bytes(seed.as_mut())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let decapsulation_key =
            PKey::private_key_from_seed(None, KeyType::ML_KEM_768, None, seed.as_ref())
                .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let encapsulation_key = decapsulation_key
            .raw_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;

        buf.clear();
        buf.extend_from_slice(&encapsulation_key);
        buf.extend_from_slice(x25519.pub_key());
        Ok(Box::new(HybridKeyExchange {
            decapsulation_key,
            x25519,
            public_key: buf,
        }))
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        let (kem_key, x25519_key) = split_share(peer_pub, ENCAPSULATION_KEY_LEN)?;
        let key = PKey::public_key_from_raw_bytes_ex(None, KeyType::ML_KEM_768, None, kem_key)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        let ctx = PkeyCtx::new(&key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        let mut ciphertext = [0; CIPHERTEXT_LEN];
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut ciphertext_len = ciphertext.len();
        let mut secret_len = kem_secret.len();
        // The fixed-size buffers match ML-KEM-768's ciphertext and shared secret sizes.
        let result = unsafe {
            let initialized =
                openssl_sys::EVP_PKEY_encapsulate_init(ctx.as_ptr(), std::ptr::null());
            if initialized > 0 {
                openssl_sys::EVP_PKEY_encapsulate(
                    ctx.as_ptr(),
                    ciphertext.as_mut_ptr(),
                    &mut ciphertext_len,
                    kem_secret.as_mut_ptr(),
                    &mut secret_len,
                )
            } else {
                initialized
            }
        };
        check_kem_result(
            result,
            ciphertext_len == CIPHERTEXT_LEN && secret_len == SECRET_LEN,
        )?;

        let x25519 = KX_GROUP_X25519.start_exchange(Buf::new())?;
        let x25519_public = x25519.pub_key().to_vec();
        complete_x25519(x25519, x25519_key, kem_secret.as_ref(), shared_secret)?;
        public_key.clear();
        public_key.extend_from_slice(&ciphertext);
        public_key.extend_from_slice(&x25519_public);
        Ok(())
    }
}

struct HybridKeyExchange {
    decapsulation_key: PKey<Private>,
    x25519: Box<dyn ActiveKeyExchange>,
    public_key: Buf,
}

fn split_share(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), CryptoError> {
    if share.len() != kem_len + X25519_LEN {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(share.split_at(kem_len))
}

fn check_kem_result(result: i32, valid_lengths: bool) -> Result<(), CryptoError> {
    if result <= 0 {
        let _ = openssl::error::ErrorStack::get();
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    if !valid_lengths {
        return Err(CryptoError::OperationFailed(
            CryptoOperation::CompleteKeyExchange,
        ));
    }
    Ok(())
}

fn complete_x25519(
    x25519: Box<dyn ActiveKeyExchange>,
    peer: &[u8],
    kem_secret: &[u8],
    out: &mut Buf,
) -> Result<(), CryptoError> {
    let mut secret = Buf::new();
    x25519
        .complete(peer, &mut secret)
        .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
    // RFC 10024 places ML-KEM first in both shares and the combined secret.
    out.clear();
    out.extend_from_slice(kem_secret);
    out.extend_from_slice(&secret);
    Ok(())
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let (ciphertext, x25519_key) = split_share(peer_pub, CIPHERTEXT_LEN)?;
        let ctx = PkeyCtx::new(&self.decapsulation_key)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        let mut kem_secret = Zeroizing::new([0; SECRET_LEN]);
        let mut secret_len = kem_secret.len();
        // The ciphertext length is checked above; the output holds one ML-KEM secret.
        let result = unsafe {
            let initialized =
                openssl_sys::EVP_PKEY_decapsulate_init(ctx.as_ptr(), std::ptr::null());
            if initialized > 0 {
                openssl_sys::EVP_PKEY_decapsulate(
                    ctx.as_ptr(),
                    kem_secret.as_mut_ptr(),
                    &mut secret_len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                )
            } else {
                initialized
            }
        };
        check_kem_result(result, secret_len == SECRET_LEN)?;
        complete_x25519(self.x25519, x25519_key, kem_secret.as_ref(), out)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl std::fmt::Debug for HybridKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        assert_eq!(client.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
        let mut server_share = Buf::new();
        let mut server_secret = Buf::new();
        KX_GROUP_X25519_MLKEM768
            .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
            .unwrap();
        assert_eq!(server_share.len(), CIPHERTEXT_LEN + X25519_LEN);
        let mut client_secret = Buf::new();
        client.complete(&server_share, &mut client_secret).unwrap();
        assert_eq!(client_secret.len(), 2 * SECRET_LEN);
        assert_eq!(client_secret.as_ref(), server_secret.as_ref());
    }

    #[test]
    fn interoperates_with_aws_lc_in_both_roles() {
        let provider = dimpl::crypto::aws_lc_rs::default_provider();
        let aws_lc = *provider
            .kx_groups
            .iter()
            .find(|group| group.name() == NamedGroup::X25519MLKEM768)
            .unwrap();
        let openssl: &dyn SupportedKxGroup = &KX_GROUP_X25519_MLKEM768;
        for (client_group, server_group) in [(openssl, aws_lc), (aws_lc, openssl)] {
            let client = client_group.start_exchange(Buf::new()).unwrap();
            let mut server_share = Buf::new();
            let mut server_secret = Buf::new();
            server_group
                .complete_exchange(client.pub_key(), &mut server_share, &mut server_secret)
                .unwrap();
            let mut client_secret = Buf::new();
            client.complete(&server_share, &mut client_secret).unwrap();
            assert_eq!(client_secret.as_ref(), server_secret.as_ref());
        }
    }

    #[test]
    fn invalid_shares_leave_outputs_unchanged() {
        for len in [
            0,
            ENCAPSULATION_KEY_LEN + X25519_LEN - 1,
            ENCAPSULATION_KEY_LEN + X25519_LEN,
            ENCAPSULATION_KEY_LEN + X25519_LEN + 1,
        ] {
            let mut public = Buf::new();
            public.extend_from_slice(b"public");
            let mut secret = Buf::new();
            secret.extend_from_slice(b"secret");
            assert!(
                KX_GROUP_X25519_MLKEM768
                    .complete_exchange(&vec![0; len], &mut public, &mut secret)
                    .is_err()
            );
            assert_eq!(public.as_ref(), b"public");
            assert_eq!(secret.as_ref(), b"secret");
        }
        for len in [
            0,
            CIPHERTEXT_LEN + X25519_LEN - 1,
            CIPHERTEXT_LEN + X25519_LEN,
            CIPHERTEXT_LEN + X25519_LEN + 1,
        ] {
            let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
            let mut secret = Buf::new();
            secret.extend_from_slice(b"secret");
            assert!(client.complete(&vec![0; len], &mut secret).is_err());
            assert_eq!(secret.as_ref(), b"secret");
        }
    }

    #[test]
    fn noncanonical_kem_key_is_rejected() {
        let client = KX_GROUP_X25519_MLKEM768.start_exchange(Buf::new()).unwrap();
        let mut share = client.pub_key().to_vec();
        share[..ENCAPSULATION_KEY_LEN].fill(0xff);
        assert!(
            KX_GROUP_X25519_MLKEM768
                .complete_exchange(&share, &mut Buf::new(), &mut Buf::new())
                .is_err()
        );
    }
}
