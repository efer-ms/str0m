//! DTLS implementation using OpenSSL via dimpl.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use str0m_proto::crypto::dtls::DtlsImplError;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsInstance, DtlsOutput, DtlsProvider};
use str0m_proto::crypto::{CryptoError, DtlsVersion};

// ============================================================================
// DTLS Provider Implementation
// ============================================================================

pub(super) struct OsslDtlsProvider;

impl std::fmt::Debug for OsslDtlsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsslDtlsProvider").finish()
    }
}

impl DtlsProvider for OsslDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        crate::cert::generate_certificate_impl().ok()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        static CONFIG: SharedConfig = SharedConfig::new();

        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        let config = CONFIG.get(mtu, || build_config(mtu, self.is_test()))?;
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "Unknown DTLS version: {dtls_version}"
                )));
            }
        };

        Ok(Box::new(DimplDtlsInstance { dtls }))
    }
}

/// The dimpl config of the most recently used MTU, shared by the instances using it.
///
/// Building a config makes dimpl validate the crypto provider, which runs known-answer
/// tests and a key exchange for every supported group. That takes milliseconds, so
/// building one for each instance would dominate the cost of creating it.
///
/// Endpoints normally use one MTU, so only the latest config is kept.
struct SharedConfig {
    latest: Mutex<Option<(Option<usize>, Arc<dimpl::Config>)>>,
}

impl SharedConfig {
    const fn new() -> Self {
        SharedConfig {
            latest: Mutex::new(None),
        }
    }

    /// Return the config for `mtu`, calling `build` unless it is the latest one.
    ///
    /// Concurrent callers wait for `build` instead of repeating it. Errors are not kept.
    fn get(
        &self,
        mtu: Option<usize>,
        build: impl FnOnce() -> Result<dimpl::Config, CryptoError>,
    ) -> Result<Arc<dimpl::Config>, CryptoError> {
        // The value is only ever replaced whole, so a panic in `build` leaves it valid.
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some((latest_mtu, config)) = latest.as_ref() {
            if *latest_mtu == mtu {
                return Ok(config.clone());
            }
        }

        let config = Arc::new(build()?);
        *latest = Some((mtu, config.clone()));
        Ok(config)
    }
}

fn build_config(mtu: Option<usize>, is_test: bool) -> Result<dimpl::Config, CryptoError> {
    // ICE verifies return routability before DTLS, making server cookies redundant.
    let mut builder = dimpl::Config::builder().use_server_cookie(false);
    if let Some(mtu) = mtu {
        builder = builder.mtu(mtu);
    }
    if is_test {
        // We need the DTLS impl to be deterministic for the BWE tests.
        builder = builder.dangerously_set_rng_seed(42);
    }

    builder
        .with_crypto_provider(crate::dimpl_provider::default_provider())
        .build()
        .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {e}")))
}

// ============================================================================
// Dimpl DTLS Instance Wrapper
// ============================================================================

struct DimplDtlsInstance {
    dtls: dimpl::Dtls,
}

impl std::fmt::Debug for DimplDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DimplDtlsInstance")
            .field("is_active", &self.dtls.is_active())
            .finish()
    }
}

impl DtlsInstance for DimplDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_built_once_per_mtu_change() {
        let shared = SharedConfig::new();
        let mut builds = 0;
        let mut get = |mtu| {
            shared
                .get(mtu, || {
                    builds += 1;
                    build_config(mtu, false)
                })
                .unwrap()
        };

        let first = get(Some(1150));
        let second = get(Some(1150));
        let other = get(Some(1200));

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!((first.mtu(), other.mtu()), (1150, 1200));
        assert_eq!(builds, 2);
    }

    #[test]
    fn failed_build_is_retried() {
        let shared = SharedConfig::new();
        let too_small = Some(1);

        assert!(
            shared
                .get(too_small, || build_config(too_small, false))
                .is_err()
        );
        assert!(shared.get(too_small, || build_config(None, false)).is_ok());
    }
}
