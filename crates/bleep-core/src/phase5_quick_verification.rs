//! Phase-5 quick verification tests.
//!
//! Wired into the crate as `#[cfg(test)] mod phase5_quick_verification;`, so it compiles and
//! runs under `cargo test -p bleep-core`. The "DEFERRED TO PR-5" note that
//! used to open this file was stale: the module has been part of the build
//! since it was wired into `lib.rs`. See ORPHAN_DISPOSITIONS.md.

// PHASE 5: Quick Verification Test
// Tests that Phase 5 modules can be created and used

#[cfg(test)]
mod phase5_quick_tests {
    use crate::migration_rules::ParameterValue;
    use crate::protocol_version::{ProtocolVersion, ProtocolVersionManager};
    use crate::rollback_mechanism::RollbackMechanism;
    use crate::upgrade_engine::UpgradeEngine;

    #[test]
    fn test_phase5_protocol_version_creation() {
        let v = ProtocolVersion::new(1, 0, 0);
        assert_eq!(v.major, 1);
        assert_eq!(v.minor, 0);
        assert_eq!(v.patch, 0);
    }

    #[test]
    fn test_phase5_version_manager_creation() {
        let _manager = ProtocolVersionManager::new(ProtocolVersion::new(1, 0, 0), 0);
        // If this compiles, Phase 5 modules are working
    }

    #[test]
    fn test_phase5_upgrade_engine_creation() {
        let _engine = UpgradeEngine::new(ProtocolVersion::new(1, 0, 0), 0);
        // If this compiles, UpgradeEngine is working
    }

    #[test]
    fn test_phase5_rollback_mechanism_creation() {
        let _mechanism = RollbackMechanism::new(ProtocolVersion::new(1, 0, 0), 0);
        // If this compiles, RollbackMechanism is working
    }

    #[test]
    fn test_phase5_parameter_value_creation() {
        let v = ParameterValue::U64(100);
        assert_eq!(v.as_u64(), Some(100));
    }
}
