//! Standalone compile/test harness for Nixward's policy and hardware fact modules.
//! This compiles the exact source modules with their direct dependencies, not the full workspace.

#[path = "../../../src/home_network_profile.rs"]
pub mod home_network_profile;
#[path = "../../../src/hardware_fact.rs"]
pub mod hardware_fact;

#[cfg(test)]
mod fixture_tests {
    use super::hardware_fact::{HardwareFactStatus, HardwareFactsFixture, HardwareAssetRole};
    use super::home_network_profile::HomeNetworkProfile;

    #[test]
    fn home_network_fixture_deserializes_and_validates() {
        let profile: HomeNetworkProfile = serde_json::from_str(include_str!(
            "../../../docs/fixtures/home-network-profile-v0.1.json"
        )).expect("home network fixture must match typed policy");
        profile.validate().expect("home network intent must validate");
        let first = profile.digest_hex().unwrap();
        let second = profile.digest_hex().unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
    }

    fn validate_hardware_fixture(mut fixture: HardwareFactsFixture, expected_role: HardwareAssetRole) {
        assert_eq!(fixture.asset_role, expected_role);
        for fact in fixture.facts.iter_mut() {
            if matches!(fact.status, HardwareFactStatus::Observed | HardwareFactStatus::Derived | HardwareFactStatus::Stale) {
                // Synthetic fixtures contain digest placeholders; recompute them
                // using the exact Rust fact serializer before integrity validation.
                *fact = fact.clone().seal().expect("known fixture facts must be sealable");
            }
        }
        fixture.validate().expect("hardware fact set must validate");
        assert!(!fixture.facts.is_empty());
    }

    #[test]
    fn laptop_facts_do_not_assume_battery_or_suspend_success() {
        let fixture: HardwareFactsFixture = serde_json::from_str(include_str!(
            "../../../docs/fixtures/hardware-facts-laptop-v0.1.synthetic.json"
        )).unwrap();
        assert!(fixture.facts.iter().any(|f| f.path == "battery.health" && f.status == HardwareFactStatus::Unavailable));
        assert!(fixture.facts.iter().any(|f| f.path == "power.suspend-resume-test" && f.status == HardwareFactStatus::Unknown));
        validate_hardware_fixture(fixture, HardwareAssetRole::Laptop);
    }

    #[test]
    fn workstation_facts_preserve_unknown_ecc_and_permission_denied_secure_boot() {
        let fixture: HardwareFactsFixture = serde_json::from_str(include_str!(
            "../../../docs/fixtures/hardware-facts-workstation-v0.1.synthetic.json"
        )).unwrap();
        assert!(fixture.facts.iter().any(|f| f.path == "memory.ecc-operational-status" && f.status == HardwareFactStatus::Unknown));
        assert!(fixture.facts.iter().any(|f| f.path == "firmware.secure-boot-state" && f.status == HardwareFactStatus::PermissionDenied));
        validate_hardware_fixture(fixture, HardwareAssetRole::Workstation);
    }

    #[test]
    fn home_server_does_not_assume_ecc_redfish_or_backup_success() {
        let fixture: HardwareFactsFixture = serde_json::from_str(include_str!(
            "../../../docs/fixtures/hardware-facts-home-server-v0.1.synthetic.json"
        )).unwrap();
        assert!(fixture.facts.iter().any(|f| f.path == "memory.ecc-operational-status" && f.status == HardwareFactStatus::Unknown));
        assert!(fixture.facts.iter().any(|f| f.path == "management.redfish-service" && f.status == HardwareFactStatus::Unavailable));
        assert!(fixture.facts.iter().any(|f| f.path == "backup.restore-test" && f.status == HardwareFactStatus::Unknown));
        validate_hardware_fixture(fixture, HardwareAssetRole::HomeServer);
    }

    #[test]
    fn gateway_does_not_assume_ipv6_or_firewall_enforcement() {
        let fixture: HardwareFactsFixture = serde_json::from_str(include_str!(
            "../../../docs/fixtures/hardware-facts-gateway-v0.1.synthetic.json"
        )).unwrap();
        assert!(fixture.facts.iter().any(|f| f.path == "network.ipv6-firewall-parity" && f.status == HardwareFactStatus::Unknown));
        assert!(fixture.facts.iter().any(|f| f.path == "network.wan-ingress-negative-test" && f.status == HardwareFactStatus::Unknown));
        validate_hardware_fixture(fixture, HardwareAssetRole::Gateway);
    }
}
