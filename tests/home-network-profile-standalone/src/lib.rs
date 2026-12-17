//! Standalone compile/test harness for the Nixward home-site network profile.
//!
//! This compiles the exact source module from `src/` with its direct
//! dependencies. It does not claim that the extracted public repository is
//! the full upstream Nixward/Symthaea workspace.

#[path = "../../../src/home_network_profile.rs"]
pub mod home_network_profile;

#[cfg(test)]
mod fixture_tests {
    use super::home_network_profile::HomeNetworkProfile;

    #[test]
    fn checked_in_home_network_fixture_deserializes_and_validates() {
        let profile: HomeNetworkProfile = serde_json::from_str(include_str!(
            "../../../docs/fixtures/home-network-profile-v0.1.json"
        ))
        .expect("home-network fixture must match the typed Rust model");

        profile
            .validate()
            .expect("home-network fixture must pass typed policy validation");

        let first = profile.digest_hex().expect("valid fixture must hash");
        let second = profile.digest_hex().expect("same fixture must hash again");
        assert_eq!(first, second, "digest must be deterministic for the same profile");
        assert_eq!(first.len(), 64, "BLAKE3 digest must be 32-byte lowercase hex");
    }
}

#[path = "../../../src/hardware_fact.rs"]
pub mod hardware_fact;

#[cfg(test)]
mod hardware_fixture_tests {
    use super::hardware_fact::{HardwareFactStatus, HardwareFactsFixture};

    #[test]
    fn synthetic_hardware_fixture_preserves_unknown_and_failure_states() {
        let mut fixture: HardwareFactsFixture = serde_json::from_str(include_str!(
            "../../../docs/fixtures/hardware-facts-workstation-v0.1.synthetic.json"
        )).expect("hardware fact fixture must deserialize");

        // Synthetic fixture digests are format placeholders. Reseal known
        // test values with the Rust profile algorithm; absent facts remain
        // explicit and must have no fabricated value.
        for fact in fixture.facts.iter_mut() {
            if matches!(fact.status, HardwareFactStatus::Observed | HardwareFactStatus::Derived | HardwareFactStatus::Stale) {
                *fact = fact.clone().seal().expect("known synthetic fact must be sealable");
            }
        }
        fixture.validate().expect("resealed fixture must satisfy the typed contract");
        assert!(fixture.facts.iter().any(|f| f.status == HardwareFactStatus::Unknown));
        assert!(fixture.facts.iter().any(|f| f.status == HardwareFactStatus::Unavailable));
        assert!(fixture.facts.iter().any(|f| f.status == HardwareFactStatus::PermissionDenied));
    }
}
