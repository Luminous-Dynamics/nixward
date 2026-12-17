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
