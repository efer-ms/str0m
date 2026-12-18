//! DTLS implementation using OpenSSL via dimpl.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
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
        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        let config = dtls_config(mtu, self.is_test())?;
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

fn dtls_config(mtu: Option<usize>, deterministic: bool) -> Result<Arc<dimpl::Config>, CryptoError> {
    static CACHE: OnceLock<Mutex<ConfigCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(ConfigCache::default()));
    lock_cache(cache).get_or_build(mtu, deterministic)
}

fn lock_cache(cache: &Mutex<ConfigCache>) -> MutexGuard<'_, ConfigCache> {
    // The cache only changes after a successful build, so a panic during
    // validation cannot leave it inconsistent.
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

// Config contains no connection RNG, certificates or ephemeral keys.
#[derive(Default)]
struct ConfigCache {
    configs: VecDeque<Arc<dimpl::Config>>,
    default_mtu: Option<usize>,
}

impl ConfigCache {
    fn get_or_build(
        &mut self,
        mtu: Option<usize>,
        deterministic: bool,
    ) -> Result<Arc<dimpl::Config>, CryptoError> {
        let rng_seed = deterministic.then_some(TEST_RNG_SEED);
        if let Some(config) = self.find(mtu.or(self.default_mtu), rng_seed) {
            return Ok(config);
        }

        // ICE verifies return routability before DTLS, making server cookies redundant.
        let mut builder = dimpl::Config::builder().use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        if let Some(seed) = rng_seed {
            builder = builder.dangerously_set_rng_seed(seed);
        }
        // Serialize misses so concurrent connections validate a configuration only once.
        let config = builder
            .with_crypto_provider(crate::dimpl_provider::default_provider())
            .build()
            .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {e}")))?;
        let effective_mtu = config.mtu();
        if mtu.is_none() {
            self.default_mtu = Some(effective_mtu);
        }
        // Learn the upstream default without hardcoding it, including when an
        // explicitly requested default MTU was cached before the first None.
        if let Some(config) = self.find(Some(effective_mtu), rng_seed) {
            return Ok(config);
        }
        let config = Arc::new(config);
        if self.configs.len() == MAX_CACHED_CONFIGS {
            self.configs.pop_front();
        }
        self.configs.push_back(config.clone());
        Ok(config)
    }

    fn find(&self, mtu: Option<usize>, rng_seed: Option<u64>) -> Option<Arc<dimpl::Config>> {
        self.configs
            .iter()
            .find(|config| Some(config.mtu()) == mtu && config.rng_seed() == rng_seed)
            .cloned()
    }
}

const TEST_RNG_SEED: u64 = 42;
const MAX_CACHED_CONFIGS: usize = 8;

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
    fn config_cache_reuses_effective_mtu_and_separates_test_mode() {
        let mut cache = ConfigCache::default();
        let default = cache.get_or_build(None, false).unwrap();
        assert!(Arc::ptr_eq(
            &default,
            &cache.get_or_build(None, false).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &default,
            &cache.get_or_build(Some(default.mtu()), false).unwrap()
        ));
        assert_eq!(default.rng_seed(), None);
        assert!(!default.use_server_cookie());
        let deterministic = cache.get_or_build(None, true).unwrap();
        assert!(!Arc::ptr_eq(&default, &deterministic));
        assert_eq!(deterministic.rng_seed(), Some(TEST_RNG_SEED));
        let different_mtu = cache.get_or_build(Some(default.mtu() + 1), false).unwrap();
        assert_eq!(different_mtu.mtu(), default.mtu() + 1);
        assert!(!Arc::ptr_eq(&default, &different_mtu));

        let mut explicit_first = ConfigCache::default();
        let explicit = explicit_first
            .get_or_build(Some(default.mtu()), false)
            .unwrap();
        assert!(Arc::ptr_eq(
            &explicit,
            &explicit_first.get_or_build(None, false).unwrap()
        ));
        assert_eq!(explicit_first.configs.len(), 1);
    }

    #[test]
    fn config_cache_evicts_without_invalidating_live_configs() {
        let mut cache = ConfigCache::default();
        let first = cache.get_or_build(None, false).unwrap();
        for offset in 1..=MAX_CACHED_CONFIGS {
            cache
                .get_or_build(Some(first.mtu() + offset), false)
                .unwrap();
        }
        assert_eq!(cache.configs.len(), MAX_CACHED_CONFIGS);
        let replacement = cache.get_or_build(None, false).unwrap();
        assert!(!Arc::ptr_eq(&first, &replacement));
        assert_eq!(first.mtu(), replacement.mtu());
        assert_eq!(cache.configs.len(), MAX_CACHED_CONFIGS);
    }

    #[test]
    fn config_cache_does_not_cache_failed_builds() {
        let mut cache = ConfigCache::default();
        for _ in 0..2 {
            let error = cache.get_or_build(Some(0), false).unwrap_err();
            assert!(error.to_string().contains("dimpl config creation failed"));
            assert!(cache.configs.is_empty());
            assert!(cache.default_mtu.is_none());
        }
        assert!(cache.get_or_build(None, false).is_ok());
    }

    #[test]
    fn config_cache_shares_concurrent_initialization() {
        let cache = Mutex::new(ConfigCache::default());
        let barrier = std::sync::Barrier::new(4);
        let configs = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        cache.lock().unwrap().get_or_build(None, false).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(configs.iter().all(|c| Arc::ptr_eq(c, &configs[0])));
    }

    #[test]
    fn config_cache_recovers_after_panicking_build() {
        let cache = Mutex::new(ConfigCache::default());
        let cached = cache.lock().unwrap().get_or_build(None, false).unwrap();
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = cache.lock().unwrap();
            panic!("simulated provider panic during validation");
        });
        assert!(poisoned.is_err() && cache.is_poisoned());
        let reused = lock_cache(&cache).get_or_build(None, false).unwrap();
        assert!(Arc::ptr_eq(&cached, &reused));
    }
}
