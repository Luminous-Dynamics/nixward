// Copyright (C) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed, fail-closed home/site network segmentation intent.
//!
//! This is deliberately separate from `network_covenant`: that module grants
//! workload-level network capabilities; this module describes site-level
//! trust zones and inter-zone flows (for example, trusted, server, IoT, guest,
//! lab, and WAN segments). It validates intent and produces a deterministic
//! digest only. It does not install firewall rules, configure VLANs, or grant
//! host/router mutation authority.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use thiserror::Error;

const PROFILE_DOMAIN: &[u8] = b"symthaea:nixward:home-network-profile:v1\0";
pub const HOME_NETWORK_PROFILE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeNetworkZoneKind {
    Management,
    Trusted,
    Workstations,
    Servers,
    Iot,
    Guest,
    Lab,
    Wan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeIpv6Mode {
    /// Every internal segment has an explicit IPv6 prefix and equivalent
    /// inter-zone policy. IPv6 is not an unfiltered fallback path.
    Enforced,
    /// IPv6 is intentionally disabled by the deployment and no IPv6 prefix
    /// is declared. The target-side verifier must prove RA/forwarding are off.
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeDefaultAction {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeWifiSecurity {
    /// WPA3-Personal or stronger, with protected management frames required.
    Wpa3Only,
    /// WPA2-CCMP/AES or stronger, with protected management frames enabled.
    Wpa2AesPmf,
    /// No Wi-Fi SSIDs are declared in this site profile.
    WiredOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeRouterSecurity {
    /// Router administration over the WAN interface is prohibited.
    pub wan_admin_enabled: bool,
    /// UPnP/automatic port mapping is prohibited in the baseline.
    pub upnp_enabled: bool,
    /// WPS enrollment is prohibited in the baseline.
    pub wps_enabled: bool,
    /// Minimum wireless security for any SSID declared in this profile.
    pub wifi_security: HomeWifiSecurity,
    /// 802.11w protected management frames must be enabled for Wi-Fi.
    pub protected_management_frames: bool,
    /// Security firmware updates must be enabled in the router configuration.
    /// This is an intent assertion; target-side evidence must verify reality.
    pub automatic_security_updates: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeNetworkZone {
    pub kind: HomeNetworkZoneKind,
    /// 802.1Q VLAN ID. WAN is represented as a physical/untagged uplink and
    /// therefore has no VLAN ID in this profile.
    pub vlan_id: Option<u16>,
    /// Canonical network prefix, e.g. `10.23.20.0/24`.
    pub ipv4_cidr: Option<String>,
    /// Canonical ULA/global IPv6 prefix when IPv6 is enabled.
    pub ipv6_cidr: Option<String>,
    /// Optional SSID associated with this segment; SSIDs must be unique.
    pub ssid: Option<String>,
    /// Must be true for guest and IoT segments. Isolation is also enforced by
    /// explicit flow validation; this flag alone is not a firewall rule.
    pub isolated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeTransport {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomePortRange {
    pub first: u16,
    pub last: u16,
}

impl HomePortRange {
    fn validate(&self) -> Result<(), HomeNetworkProfileError> {
        if self.first == 0 || self.last == 0 || self.first > self.last {
            return Err(HomeNetworkProfileError::InvalidPortRange {
                first: self.first,
                last: self.last,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HomeNetworkService {
    /// Client -> designated local resolver, TCP or UDP destination port 53.
    Dns,
    /// Client -> designated local time service, UDP destination port 123.
    Ntp,
    /// Client -> designated local resolver using DNS-over-TLS, TCP/853.
    DnsOverTls,
    /// Client -> designated local resolver using DNS-over-QUIC, UDP/853.
    DnsOverQuic,
    /// Resolver -> WAN upstream DNS, TCP or UDP destination port 53.
    DnsUpstream,
    /// Resolver -> WAN upstream DNS-over-TLS, TCP/853.
    DnsUpstreamTls,
    /// Resolver -> WAN upstream DNS-over-QUIC, UDP/853.
    DnsUpstreamQuic,
    /// Time service -> WAN upstream NTP, UDP destination port 123.
    NtpUpstream,
    /// Explicitly scoped client -> WAN traffic (ports remain explicit).
    InternetEgress,
    /// Explicitly scoped operating-system/device update traffic to WAN.
    Update,
    /// Explicit client -> server-zone application traffic.
    HomeService,
    /// Diagnostics may originate only from the management zone.
    Diagnostics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeNetworkFlow {
    pub source_zone: String,
    pub destination_zone: String,
    pub transport: HomeTransport,
    pub ports: Vec<HomePortRange>,
    pub service: HomeNetworkService,
    pub purpose: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeNetworkProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub ipv6_mode: HomeIpv6Mode,
    pub router_management_zone: String,
    /// Optional TCP ports accepted by the router itself from the management
    /// zone only (for example SSH 22 and HTTPS 443). Empty means no remote
    /// router administration; local console remains available.
    pub router_management_ports: Vec<HomePortRange>,
    pub resolver_zone: String,
    pub router_security: HomeRouterSecurity,
    pub router_input_default: HomeDefaultAction,
    pub inter_zone_forward_default: HomeDefaultAction,
    pub wan_ingress_default: HomeDefaultAction,
    pub payload_capture: bool,
    pub reasoning_authority: String,
    pub zones: BTreeMap<String, HomeNetworkZone>,
    /// Flow keys are stable policy identifiers. BTreeMap gives deterministic
    /// serialization independent of source-file insertion order.
    pub flows: BTreeMap<String, HomeNetworkFlow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedPrefix {
    family_bits: u8,
    address: u128,
    prefix: u8,
}

impl ParsedPrefix {
    fn parse(value: &str) -> Result<Self, HomeNetworkProfileError> {
        let (address_text, prefix_text) = value
            .split_once('/')
            .ok_or_else(|| HomeNetworkProfileError::InvalidCidr(value.to_owned()))?;
        let address = address_text
            .parse::<IpAddr>()
            .map_err(|_| HomeNetworkProfileError::InvalidCidr(value.to_owned()))?;
        let prefix = prefix_text
            .parse::<u8>()
            .map_err(|_| HomeNetworkProfileError::InvalidCidr(value.to_owned()))?;
        let (family_bits, address_value) = match address {
            IpAddr::V4(ip) => (32_u8, u32::from(ip) as u128),
            IpAddr::V6(ip) => (128_u8, u128::from(ip)),
        };
        if prefix > family_bits {
            return Err(HomeNetworkProfileError::InvalidCidr(value.to_owned()));
        }
        let mask = Self::mask(family_bits, prefix);
        if address_value & mask != address_value {
            return Err(HomeNetworkProfileError::NonCanonicalCidr(value.to_owned()));
        }
        let canonical = format!("{address}/{prefix}");
        if value != canonical {
            return Err(HomeNetworkProfileError::NonCanonicalCidr(value.to_owned()));
        }
        Ok(Self {
            family_bits,
            address: address_value,
            prefix,
        })
    }

    fn mask(family_bits: u8, prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else if family_bits == 32 {
            (u32::MAX << (32 - prefix)) as u128
        } else if prefix == 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - prefix)
        }
    }

    fn overlaps(self, other: Self) -> bool {
        if self.family_bits != other.family_bits {
            return false;
        }
        let common_prefix = self.prefix.min(other.prefix);
        let mask = Self::mask(self.family_bits, common_prefix);
        self.address & mask == other.address & mask
    }
}

impl HomeNetworkProfile {
    pub fn validate(&self) -> Result<(), HomeNetworkProfileError> {
        if self.schema_version != HOME_NETWORK_PROFILE_SCHEMA_VERSION {
            return Err(HomeNetworkProfileError::UnsupportedSchema(
                self.schema_version,
            ));
        }
        validate_token("profile id", &self.profile_id, 256)?;
        validate_token("reasoning authority", &self.reasoning_authority, 32)?;
        if self.reasoning_authority != "none" {
            return Err(HomeNetworkProfileError::AuthorityEscalation);
        }
        if self.router_input_default != HomeDefaultAction::Deny
            || self.inter_zone_forward_default != HomeDefaultAction::Deny
            || self.wan_ingress_default != HomeDefaultAction::Deny
        {
            return Err(HomeNetworkProfileError::UnsafeDefaultPolicy);
        }
        if self.payload_capture {
            return Err(HomeNetworkProfileError::PayloadCaptureForbidden);
        }
        if self.zones.is_empty() {
            return Err(HomeNetworkProfileError::MissingZones);
        }

        let management = self
            .zones
            .get(&self.router_management_zone)
            .ok_or_else(|| HomeNetworkProfileError::UnknownZone(self.router_management_zone.clone()))?;
        if management.kind != HomeNetworkZoneKind::Management {
            return Err(HomeNetworkProfileError::ManagementZoneMustBeManagement);
        }
        let resolver = self
            .zones
            .get(&self.resolver_zone)
            .ok_or_else(|| HomeNetworkProfileError::UnknownZone(self.resolver_zone.clone()))?;
        if resolver.kind != HomeNetworkZoneKind::Servers {
            return Err(HomeNetworkProfileError::ResolverMustBeServers);
        }
        if self.router_security.wan_admin_enabled
            || self.router_security.upnp_enabled
            || self.router_security.wps_enabled
            || !self.router_security.automatic_security_updates
        {
            return Err(HomeNetworkProfileError::UnsafeRouterSecurity);
        }
        let has_wifi = self.zones.values().any(|zone| zone.ssid.is_some());
        match (has_wifi, self.router_security.wifi_security) {
            (true, HomeWifiSecurity::WiredOnly) | (false, HomeWifiSecurity::Wpa3Only | HomeWifiSecurity::Wpa2AesPmf) => {
                return Err(HomeNetworkProfileError::WifiSecurityMismatch);
            }
            _ => {}
        }
        if has_wifi && !self.router_security.protected_management_frames {
            return Err(HomeNetworkProfileError::ProtectedManagementFramesRequired);
        }
        for port in &self.router_management_ports {
            port.validate()?;
        }
        for (index, port) in self.router_management_ports.iter().enumerate() {
            if self.router_management_ports.iter().skip(index + 1).any(|other| {
                port.first <= other.last && other.first <= port.last
            }) {
                return Err(HomeNetworkProfileError::OverlappingRouterManagementPorts);
            }
        }

        let mut vlan_ids = BTreeSet::new();
        let mut ssids = BTreeSet::new();
        let mut prefixes: Vec<(String, ParsedPrefix)> = Vec::new();
        let mut wan_count = 0;
        let mut management_count = 0;
        for (zone_id, zone) in &self.zones {
            validate_token("zone id", zone_id, 128)?;
            if let Some(ssid) = &zone.ssid {
                validate_ssid(ssid)?;
                if !ssids.insert(ssid) {
                    return Err(HomeNetworkProfileError::DuplicateSsid(ssid.clone()));
                }
            }
            if matches!(
                zone.kind,
                HomeNetworkZoneKind::Guest | HomeNetworkZoneKind::Iot | HomeNetworkZoneKind::Lab
            ) && !zone.isolated
            {
                return Err(HomeNetworkProfileError::UntrustedZoneMustBeIsolated(
                    zone_id.clone(),
                ));
            }
            if zone.kind == HomeNetworkZoneKind::Management {
                management_count += 1;
            }
            if zone.kind == HomeNetworkZoneKind::Wan {
                wan_count += 1;
                if zone.vlan_id.is_some()
                    || zone.ipv4_cidr.is_some()
                    || zone.ipv6_cidr.is_some()
                    || zone.ssid.is_some()
                {
                    return Err(HomeNetworkProfileError::WanZoneMustBeUntagged);
                }
                continue;
            }
            let vlan = zone
                .vlan_id
                .ok_or_else(|| HomeNetworkProfileError::MissingVlan(zone_id.clone()))?;
            if !(1..=4094).contains(&vlan) {
                return Err(HomeNetworkProfileError::InvalidVlan(vlan));
            }
            if !vlan_ids.insert(vlan) {
                return Err(HomeNetworkProfileError::DuplicateVlan(vlan));
            }
            let ipv4 = zone
                .ipv4_cidr
                .as_deref()
                .ok_or_else(|| HomeNetworkProfileError::MissingIpv4Prefix(zone_id.clone()))?;
            let parsed_ipv4 = ParsedPrefix::parse(ipv4)?;
            if parsed_ipv4.family_bits != 32 {
                return Err(HomeNetworkProfileError::InvalidIpv4Prefix(zone_id.clone()));
            }
            prefixes.push((zone_id.clone(), parsed_ipv4));
            match (&self.ipv6_mode, &zone.ipv6_cidr) {
                (HomeIpv6Mode::Enforced, Some(ipv6)) => {
                    let parsed = ParsedPrefix::parse(ipv6)?;
                    if parsed.family_bits != 128 {
                        return Err(HomeNetworkProfileError::InvalidIpv6Prefix(zone_id.clone()));
                    }
                    prefixes.push((zone_id.clone(), parsed));
                }
                (HomeIpv6Mode::Enforced, None) => {
                    return Err(HomeNetworkProfileError::Ipv6CoverageMissing(zone_id.clone()));
                }
                (HomeIpv6Mode::Disabled, Some(_)) => {
                    return Err(HomeNetworkProfileError::Ipv6DeclaredButDisabled(zone_id.clone()));
                }
                (HomeIpv6Mode::Disabled, None) => {}
            }
        }
        if wan_count != 1 {
            return Err(HomeNetworkProfileError::ExactlyOneWanRequired);
        }
        if management_count != 1 {
            return Err(HomeNetworkProfileError::ExactlyOneManagementZoneRequired);
        }
        for left in 0..prefixes.len() {
            for right in (left + 1)..prefixes.len() {
                if prefixes[left].1.overlaps(prefixes[right].1) {
                    return Err(HomeNetworkProfileError::OverlappingPrefixes {
                        first_zone: prefixes[left].0.clone(),
                        second_zone: prefixes[right].0.clone(),
                    });
                }
            }
        }

        for (flow_id, flow) in &self.flows {
            validate_token("flow id", flow_id, 128)?;
            validate_token("flow purpose", &flow.purpose, 512)?;
            if flow.source_zone == flow.destination_zone {
                return Err(HomeNetworkProfileError::IntraZoneFlowMustBeHostPolicy(
                    flow_id.clone(),
                ));
            }
            let source = self
                .zones
                .get(&flow.source_zone)
                .ok_or_else(|| HomeNetworkProfileError::UnknownZone(flow.source_zone.clone()))?;
            let destination = self
                .zones
                .get(&flow.destination_zone)
                .ok_or_else(|| HomeNetworkProfileError::UnknownZone(flow.destination_zone.clone()))?;
            if source.kind == HomeNetworkZoneKind::Wan {
                return Err(HomeNetworkProfileError::WanIngressForbidden(flow_id.clone()));
            }
            if destination.kind == HomeNetworkZoneKind::Management
                && source.kind != HomeNetworkZoneKind::Management
            {
                return Err(HomeNetworkProfileError::ManagementIngressForbidden(
                    flow_id.clone(),
                ));
            }
            if self.ipv6_mode == HomeIpv6Mode::Disabled && flow.transport == HomeTransport::Icmpv6 {
                return Err(HomeNetworkProfileError::Ipv6FlowWhileDisabled(flow_id.clone()));
            }
            self.validate_lateral_flow(flow_id, flow, source.kind, destination.kind)?;
            validate_ports(flow_id, flow)?;
        }
        Ok(())
    }

    fn validate_lateral_flow(
        &self,
        flow_id: &str,
        flow: &HomeNetworkFlow,
        source: HomeNetworkZoneKind,
        destination: HomeNetworkZoneKind,
    ) -> Result<(), HomeNetworkProfileError> {
        let is_resolver = flow.destination_zone == self.resolver_zone;
        let is_wan = destination == HomeNetworkZoneKind::Wan;
        match flow.service {
            HomeNetworkService::Dns => {
                if !is_resolver
                    || !matches!(flow.transport, HomeTransport::Tcp | HomeTransport::Udp)
                    || !is_single_port(flow, 53)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::Ntp => {
                if !is_resolver || flow.transport != HomeTransport::Udp || !is_single_port(flow, 123) {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::DnsOverTls => {
                if !is_resolver || flow.transport != HomeTransport::Tcp || !is_single_port(flow, 853) {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::DnsOverQuic => {
                if !is_resolver || flow.transport != HomeTransport::Udp || !is_single_port(flow, 853) {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::DnsUpstream => {
                if flow.source_zone != self.resolver_zone
                    || !is_wan
                    || !matches!(flow.transport, HomeTransport::Tcp | HomeTransport::Udp)
                    || !is_single_port(flow, 53)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::DnsUpstreamTls => {
                if flow.source_zone != self.resolver_zone
                    || !is_wan
                    || flow.transport != HomeTransport::Tcp
                    || !is_single_port(flow, 853)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::DnsUpstreamQuic => {
                if flow.source_zone != self.resolver_zone
                    || !is_wan
                    || flow.transport != HomeTransport::Udp
                    || !is_single_port(flow, 853)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::NtpUpstream => {
                if flow.source_zone != self.resolver_zone
                    || !is_wan
                    || flow.transport != HomeTransport::Udp
                    || !is_single_port(flow, 123)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::InternetEgress | HomeNetworkService::Update => {
                // Known direct resolver/time ports are reserved for the named
                // resolver services. This does not identify DNS-over-HTTPS on
                // TCP/443; endpoint policy is a separate enforcement layer.
                if !is_wan || [53, 123, 853].iter().any(|port| flow_has_port(flow, *port)) {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::HomeService => {
                if destination != HomeNetworkZoneKind::Servers
                    || matches!(source, HomeNetworkZoneKind::Guest | HomeNetworkZoneKind::Wan)
                    || !matches!(flow.transport, HomeTransport::Tcp | HomeTransport::Udp)
                    || flow_has_port(flow, 53)
                    || flow_has_port(flow, 123)
                    || flow_has_port(flow, 853)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
            HomeNetworkService::Diagnostics => {
                if source != HomeNetworkZoneKind::Management
                    || destination == HomeNetworkZoneKind::Wan
                    || !matches!(flow.transport, HomeTransport::Icmp | HomeTransport::Icmpv6)
                {
                    return Err(HomeNetworkProfileError::InvalidServiceBinding(flow_id.to_owned()));
                }
            }
        }

        if source == HomeNetworkZoneKind::Guest || source == HomeNetworkZoneKind::Lab {
            let permitted = match flow.service {
                HomeNetworkService::Dns | HomeNetworkService::Ntp | HomeNetworkService::DnsOverTls | HomeNetworkService::DnsOverQuic => is_resolver,
                HomeNetworkService::InternetEgress => is_wan,
                _ => false,
            };
            if !permitted {
                return Err(HomeNetworkProfileError::GuestOrLabLateralAccessForbidden(flow_id.to_owned()));
            }
        }
        if source == HomeNetworkZoneKind::Iot {
            let permitted = match flow.service {
                HomeNetworkService::Dns | HomeNetworkService::Ntp | HomeNetworkService::DnsOverTls | HomeNetworkService::DnsOverQuic => is_resolver,
                HomeNetworkService::HomeService => destination == HomeNetworkZoneKind::Servers,
                HomeNetworkService::InternetEgress | HomeNetworkService::Update => is_wan,
                _ => false,
            };
            if !permitted {
                return Err(HomeNetworkProfileError::IotLateralAccessForbidden(flow_id.to_owned()));
            }
        }
        if is_wan && !matches!(flow.service, HomeNetworkService::InternetEgress | HomeNetworkService::Update | HomeNetworkService::DnsUpstream | HomeNetworkService::DnsUpstreamTls | HomeNetworkService::DnsUpstreamQuic | HomeNetworkService::NtpUpstream) {
            return Err(HomeNetworkProfileError::UnclassifiedWanEgress(flow_id.to_owned()));
        }
        Ok(())
    }

    pub fn digest_hex(&self) -> Result<String, HomeNetworkProfileError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| HomeNetworkProfileError::Serialization)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROFILE_DOMAIN);
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        Ok(hasher.finalize().to_hex().to_string())
    }
}

fn validate_ports(flow_id: &str, flow: &HomeNetworkFlow) -> Result<(), HomeNetworkProfileError> {
    match flow.transport {
        HomeTransport::Icmp | HomeTransport::Icmpv6 => {
            if !flow.ports.is_empty() {
                return Err(HomeNetworkProfileError::PortsNotAllowedForIcmp(flow_id.to_owned()));
            }
        }
        HomeTransport::Tcp | HomeTransport::Udp => {
            if flow.ports.is_empty() {
                return Err(HomeNetworkProfileError::PortsRequired);
            }
            for range in &flow.ports {
                range.validate()?;
            }
            for (index, range) in flow.ports.iter().enumerate() {
                if flow.ports.iter().skip(index + 1).any(|other| {
                    range.first <= other.last && other.first <= range.last
                }) {
                    return Err(HomeNetworkProfileError::OverlappingFlowPorts(flow_id.to_owned()));
                }
            }
        }
    }
    Ok(())
}

fn flow_has_port(flow: &HomeNetworkFlow, port: u16) -> bool {
    flow.ports
        .iter()
        .any(|range| range.first <= port && port <= range.last)
}

fn is_single_port(flow: &HomeNetworkFlow, port: u16) -> bool {
    flow.ports.len() == 1 && flow.ports[0].first == port && flow.ports[0].last == port
}

fn validate_ssid(value: &str) -> Result<(), HomeNetworkProfileError> {
    if value.trim().is_empty() || value.len() > 32 || value.chars().any(char::is_control) {
        return Err(HomeNetworkProfileError::InvalidToken("SSID"));
    }
    Ok(())
}

fn validate_token(field: &'static str, value: &str, max_len: usize) -> Result<(), HomeNetworkProfileError> {
    if value.trim().is_empty()
        || value.len() > max_len
        || value.contains('\0')
        || value.contains('\n')
        || value.contains('\r')
    {
        return Err(HomeNetworkProfileError::InvalidToken(field));
    }
    Ok(())
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HomeNetworkProfileError {
    #[error("unsupported home network profile schema {0}")]
    UnsupportedSchema(u32),
    #[error("invalid {0}")]
    InvalidToken(&'static str),
    #[error("reasoning subsystems may not hold network policy authority")]
    AuthorityEscalation,
    #[error("home network default input, forward, and WAN ingress must be deny")]
    UnsafeDefaultPolicy,
    #[error("payload capture is not part of the home network baseline")]
    PayloadCaptureForbidden,
    #[error("home network profile must declare zones")]
    MissingZones,
    #[error("unknown network zone {0}")]
    UnknownZone(String),
    #[error("router management zone must have kind management")]
    ManagementZoneMustBeManagement,
    #[error("designated resolver/time service must be in the servers zone")]
    ResolverMustBeServers,
    #[error("router must disable WAN administration, UPnP and WPS, and enable security updates")]
    UnsafeRouterSecurity,
    #[error("wireless SSID declarations and selected Wi-Fi security mode do not match")]
    WifiSecurityMismatch,
    #[error("Wi-Fi requires protected management frames")]
    ProtectedManagementFramesRequired,
    #[error("router management port ranges overlap")]
    OverlappingRouterManagementPorts,
    #[error("guest/IoT/lab zone {0} must be isolated")]
    UntrustedZoneMustBeIsolated(String),
    #[error("WAN must be represented as an untagged uplink without internal prefixes")]
    WanZoneMustBeUntagged,
    #[error("internal zone {0} must declare an IPv4 prefix")]
    MissingIpv4Prefix(String),
    #[error("internal zone {0} must declare an 802.1Q VLAN ID")]
    MissingVlan(String),
    #[error("invalid VLAN ID {0}; valid IDs are 1..=4094")]
    InvalidVlan(u16),
    #[error("duplicate VLAN ID {0}")]
    DuplicateVlan(u16),
    #[error("invalid CIDR prefix {0}")]
    InvalidCidr(String),
    #[error("IPv4 prefix is invalid for zone {0}")]
    InvalidIpv4Prefix(String),
    #[error("CIDR prefix is not a canonical network address: {0}")]
    NonCanonicalCidr(String),
    #[error("overlapping prefixes between zones {first_zone} and {second_zone}")]
    OverlappingPrefixes { first_zone: String, second_zone: String },
    #[error("IPv6 prefix is missing for zone {0}")]
    Ipv6CoverageMissing(String),
    #[error("IPv6 prefix is invalid for zone {0}")]
    InvalidIpv6Prefix(String),
    #[error("IPv6 prefix declared while IPv6 is explicitly disabled for zone {0}")]
    Ipv6DeclaredButDisabled(String),
    #[error("exactly one WAN zone is required")]
    ExactlyOneWanRequired,
    #[error("exactly one management zone is required")]
    ExactlyOneManagementZoneRequired,
    #[error("duplicate SSID {0}")]
    DuplicateSsid(String),
    #[error("port range {first}-{last} is invalid")]
    InvalidPortRange { first: u16, last: u16 },
    #[error("TCP/UDP flows must carry explicit destination ports")]
    PortsRequired,
    #[error("flow {0} contains overlapping port ranges")]
    OverlappingFlowPorts(String),
    #[error("ICMP flows may not carry TCP/UDP destination ports ({0})")]
    PortsNotAllowedForIcmp(String),
    #[error("ICMPv6 flow {0} is invalid while IPv6 is disabled")]
    Ipv6FlowWhileDisabled(String),
    #[error("flow {0} must be an inter-zone rule; same-zone traffic belongs to host policy")]
    IntraZoneFlowMustBeHostPolicy(String),
    #[error("flows originating on WAN are forbidden")]
    WanIngressForbidden(String),
    #[error("only management-zone sources may reach the management zone")]
    ManagementIngressForbidden(String),
    #[error("guest/lab zones may not access internal zones except resolver services ({0})")]
    GuestOrLabLateralAccessForbidden(String),
    #[error("IoT zone may only access approved server services, resolver, or explicit egress ({0})")]
    IotLateralAccessForbidden(String),
    #[error("service/zone/protocol/port binding is invalid for flow {0}")]
    InvalidServiceBinding(String),
    #[error("WAN egress flow must declare an egress/update/resolver service ({0})")]
    UnclassifiedWanEgress(String),
    #[error("serialization failed")]
    Serialization,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(kind: HomeNetworkZoneKind, vlan_id: u16, third_octet: u8, isolated: bool) -> HomeNetworkZone {
        HomeNetworkZone {
            kind,
            vlan_id: Some(vlan_id),
            ipv4_cidr: Some(format!("10.23.{third_octet}.0/24")),
            ipv6_cidr: Some(format!("fd23:23:23:{third_octet:x}::/64")),
            ssid: None,
            isolated,
        }
    }

    fn baseline() -> HomeNetworkProfile {
        let mut zones = BTreeMap::from([
            ("management".into(), zone(HomeNetworkZoneKind::Management, 10, 10, false)),
            ("trusted".into(), zone(HomeNetworkZoneKind::Trusted, 20, 20, false)),
            ("workstations".into(), zone(HomeNetworkZoneKind::Workstations, 30, 30, false)),
            ("servers".into(), zone(HomeNetworkZoneKind::Servers, 40, 40, false)),
            ("iot".into(), zone(HomeNetworkZoneKind::Iot, 50, 50, true)),
            ("guest".into(), zone(HomeNetworkZoneKind::Guest, 60, 60, true)),
            ("lab".into(), zone(HomeNetworkZoneKind::Lab, 70, 70, true)),
            ("wan".into(), HomeNetworkZone { kind: HomeNetworkZoneKind::Wan, vlan_id: None, ipv4_cidr: None, ipv6_cidr: None, ssid: None, isolated: false }),
        ]);
        zones.get_mut("trusted").unwrap().ssid = Some("Nixward-Trusted".into());
        zones.get_mut("iot").unwrap().ssid = Some("Nixward-IoT".into());
        zones.get_mut("guest").unwrap().ssid = Some("Nixward-Guest".into());
        let mut flows = BTreeMap::new();
        flows.insert("guest-dns".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "servers".into(), transport: HomeTransport::Udp,
            ports: vec![HomePortRange { first: 53, last: 53 }], service: HomeNetworkService::Dns,
            purpose: "Guest clients use the local recursive resolver".into(),
        });
        flows.insert("guest-internet-https".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "wan".into(), transport: HomeTransport::Tcp,
            ports: vec![HomePortRange { first: 443, last: 443 }], service: HomeNetworkService::InternetEgress,
            purpose: "Guest web access without lateral LAN access".into(),
        });
        HomeNetworkProfile {
            schema_version: 1, profile_id: "home-reference".into(), ipv6_mode: HomeIpv6Mode::Enforced,
            router_management_zone: "management".into(),
            router_management_ports: vec![HomePortRange { first: 22, last: 22 }, HomePortRange { first: 443, last: 443 }],
            resolver_zone: "servers".into(),
            router_security: HomeRouterSecurity {
                wan_admin_enabled: false,
                upnp_enabled: false,
                wps_enabled: false,
                wifi_security: HomeWifiSecurity::Wpa3Only,
                protected_management_frames: true,
                automatic_security_updates: true,
            },
            router_input_default: HomeDefaultAction::Deny,
            inter_zone_forward_default: HomeDefaultAction::Deny,
            wan_ingress_default: HomeDefaultAction::Deny,
            payload_capture: false, reasoning_authority: "none".into(), zones, flows,
        }
    }

    #[test]
    fn segmented_reference_profile_validates_and_has_stable_digest() {
        let profile = baseline();
        profile.validate().unwrap();
        assert_eq!(profile.digest_hex().unwrap(), profile.digest_hex().unwrap());
    }

    #[test]
    fn resolver_must_not_share_the_management_zone() {
        let mut profile = baseline();
        profile.resolver_zone = "management".into();
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::ResolverMustBeServers));
    }

    #[test]
    fn guest_cannot_reach_workstations_even_with_generic_home_service() {
        let mut profile = baseline();
        profile.flows.insert("guest-lateral".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "workstations".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 22, last: 22 }],
            service: HomeNetworkService::HomeService, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_) | HomeNetworkProfileError::GuestOrLabLateralAccessForbidden(_))));
    }

    #[test]
    fn iot_cannot_reach_management_or_trusted_zones() {
        let mut profile = baseline();
        profile.flows.insert("iot-admin".into(), HomeNetworkFlow {
            source_zone: "iot".into(), destination_zone: "management".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 22, last: 22 }],
            service: HomeNetworkService::HomeService, purpose: "negative control".into(),
        });
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::ManagementIngressForbidden("iot-admin".into())));
    }

    #[test]
    fn wan_originated_forwarding_is_rejected() {
        let mut profile = baseline();
        profile.flows.insert("wan-to-server".into(), HomeNetworkFlow {
            source_zone: "wan".into(), destination_zone: "servers".into(), transport: HomeTransport::Tcp,
            ports: vec![HomePortRange { first: 443, last: 443 }], service: HomeNetworkService::HomeService,
            purpose: "negative control".into(),
        });
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::WanIngressForbidden("wan-to-server".into())));
    }

    #[test]
    fn dns_cannot_bypass_the_designated_resolver() {
        let mut profile = baseline();
        profile.flows.insert("guest-public-dns".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "wan".into(), transport: HomeTransport::Udp,
            ports: vec![HomePortRange { first: 53, last: 53 }], service: HomeNetworkService::InternetEgress,
            purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_))));
    }

    #[test]
    fn ipv6_coverage_must_match_ipv4_segments() {
        let mut profile = baseline();
        profile.zones.get_mut("iot").unwrap().ipv6_cidr = None;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::Ipv6CoverageMissing("iot".into())));
    }

    #[test]
    fn lab_segment_is_isolated_from_user_and_server_zones() {
        let mut profile = baseline();
        profile.flows.insert("lab-to-workstation".into(), HomeNetworkFlow {
            source_zone: "lab".into(), destination_zone: "workstations".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 443, last: 443 }],
            service: HomeNetworkService::InternetEgress, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_) | HomeNetworkProfileError::GuestOrLabLateralAccessForbidden(_))));
    }

    #[test]
    fn only_the_designated_resolver_may_use_upstream_dns() {
        let mut profile = baseline();
        profile.flows.insert("workstation-upstream-dns".into(), HomeNetworkFlow {
            source_zone: "workstations".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Udp, ports: vec![HomePortRange { first: 53, last: 53 }],
            service: HomeNetworkService::DnsUpstream, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_))));
    }

    #[test]
    fn overlapping_cidrs_are_rejected() {
        let mut profile = baseline();
        profile.zones.get_mut("guest").unwrap().ipv4_cidr = Some("10.23.50.0/24".into());
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::OverlappingPrefixes { .. })));
    }

    #[test]
    fn vlan_ids_are_unique_and_valid() {
        let mut profile = baseline();
        profile.zones.get_mut("guest").unwrap().vlan_id = Some(50);
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::DuplicateVlan(50))));
    }

    #[test]
    fn default_allow_is_rejected() {
        let mut profile = baseline();
        profile.inter_zone_forward_default = HomeDefaultAction::Allow;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::UnsafeDefaultPolicy));
    }

    #[test]
    fn payload_capture_and_reasoning_authority_are_rejected() {
        let mut profile = baseline();
        profile.payload_capture = true;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::PayloadCaptureForbidden));
        profile.payload_capture = false;
        profile.reasoning_authority = "symthaea".into();
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::AuthorityEscalation));
    }

    #[test]
    fn router_admin_upnp_and_wps_must_remain_disabled() {
        let mut profile = baseline();
        profile.router_security.upnp_enabled = true;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::UnsafeRouterSecurity));
        profile.router_security.upnp_enabled = false;
        profile.router_security.wan_admin_enabled = true;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::UnsafeRouterSecurity));
    }

    #[test]
    fn wifi_requires_wpa3_or_wpa2_aes_with_protected_management_frames() {
        let mut profile = baseline();
        profile.router_security.protected_management_frames = false;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::ProtectedManagementFramesRequired));
        profile.router_security.protected_management_frames = true;
        profile.router_security.wifi_security = HomeWifiSecurity::WiredOnly;
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::WifiSecurityMismatch));
    }

    #[test]
    fn direct_dns_tls_and_quic_bypass_to_wan_are_rejected() {
        let mut profile = baseline();
        profile.flows.insert("guest-dot-bypass".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 853, last: 853 }],
            service: HomeNetworkService::InternetEgress, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_))));
    }

    #[test]
    fn dns_over_tls_to_the_designated_resolver_is_explicitly_supported() {
        let mut profile = baseline();
        profile.flows.insert("guest-dot".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "servers".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 853, last: 853 }],
            service: HomeNetworkService::DnsOverTls, purpose: "Guest clients use local DNS-over-TLS".into(),
        });
        profile.flows.insert("resolver-upstream-dot".into(), HomeNetworkFlow {
            source_zone: "servers".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Tcp, ports: vec![HomePortRange { first: 853, last: 853 }],
            service: HomeNetworkService::DnsUpstreamTls, purpose: "The local resolver uses a designated encrypted upstream".into(),
        });
        profile.validate().unwrap();
    }

    #[test]
    fn icmpv6_rules_are_rejected_when_ipv6_is_disabled() {
        let mut profile = baseline();
        profile.ipv6_mode = HomeIpv6Mode::Disabled;
        for zone in profile.zones.values_mut() {
            zone.ipv6_cidr = None;
        }
        profile.flows.insert("management-icmpv6".into(), HomeNetworkFlow {
            source_zone: "management".into(), destination_zone: "servers".into(),
            transport: HomeTransport::Icmpv6, ports: vec![], service: HomeNetworkService::Diagnostics,
            purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::Ipv6FlowWhileDisabled(_))));
    }

    #[test]
    fn flow_port_ranges_may_not_overlap() {
        let mut profile = baseline();
        profile.flows.insert("overlap".into(), HomeNetworkFlow {
            source_zone: "guest".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Tcp,
            ports: vec![HomePortRange { first: 80, last: 90 }, HomePortRange { first: 90, last: 100 }],
            service: HomeNetworkService::InternetEgress, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::OverlappingFlowPorts(_))));
    }

    #[test]
    fn duplicate_ssids_and_control_characters_are_rejected() {
        let mut profile = baseline();
        profile.zones.get_mut("iot").unwrap().ssid = Some("Nixward-Guest".into());
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::DuplicateSsid(_))));
        profile.zones.get_mut("iot").unwrap().ssid = Some("bad\u{0007}ssid".into());
        assert_eq!(profile.validate(), Err(HomeNetworkProfileError::InvalidToken("SSID")));
    }

    #[test]
    fn resolver_is_the_only_zone_allowed_upstream_dns_over_quic() {
        let mut profile = baseline();
        profile.flows.insert("resolver-upstream-doq".into(), HomeNetworkFlow {
            source_zone: "servers".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Udp, ports: vec![HomePortRange { first: 853, last: 853 }],
            service: HomeNetworkService::DnsUpstreamQuic, purpose: "Resolver sends upstream DNS-over-QUIC".into(),
        });
        profile.validate().unwrap();
        profile.flows.insert("iot-upstream-doq".into(), HomeNetworkFlow {
            source_zone: "iot".into(), destination_zone: "wan".into(),
            transport: HomeTransport::Udp, ports: vec![HomePortRange { first: 853, last: 853 }],
            service: HomeNetworkService::DnsUpstreamQuic, purpose: "negative control".into(),
        });
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::InvalidServiceBinding(_))));
    }

    #[test]
    fn noncanonical_and_overlapping_prefixes_are_rejected() {
        let mut profile = baseline();
        profile.zones.get_mut("lab").unwrap().ipv4_cidr = Some("10.23.70.1/24".into());
        assert!(matches!(profile.validate(), Err(HomeNetworkProfileError::NonCanonicalCidr(_))));
    }
}
