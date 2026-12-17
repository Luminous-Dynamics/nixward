// Copyright (C) 2024-2026 Tristan Stoltz / Luminous Dynamics
// SPDX-License-Identifier: AGPL-3.0-or-later
// Commercial licensing: see COMMERCIAL_LICENSE.md at repository root
//! Evidence-qualified hardware facts inside the existing MSP observation envelope.
//! This module does not collect hardware, define a second envelope, or authorize mutation.
//! Its BLAKE3 digest is an internal Rust serialization digest, not a cross-language signature.

use blake3::Hasher;
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use thiserror::Error;

pub const HARDWARE_FACT_SCHEMA_VERSION: u32 = 1;
const FACT_DOMAIN: &[u8] = b"symthaea:nixward:msp-hardware-fact:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareFactStatus {
    Observed,
    Derived,
    Unknown,
    Stale,
    Unavailable,
    PermissionDenied,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareEvidenceClass {
    Declared,
    Observed,
    Measured,
    Attested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareFactReasonCode {
    UnsupportedInterface,
    ProbeNotRun,
    ProbeFailed,
    NotApplicable,
    ConflictingSources,
    ParseError,
    SourceUnavailable,
    PermissionDenied,
    StaleEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareFactSource {
    pub interface: String,
    pub version: String,
    pub method: String,
}

impl HardwareFactSource {
    pub fn validate(&self) -> Result<(), HardwareFactError> {
        text("source.interface", &self.interface, 256)?;
        text("source.version", &self.version, 128)?;
        text("source.method", &self.method, 512)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareMeasurement {
    pub instrument_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration_reference: Option<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_temperature_c: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u64>,
    pub uncertainty: String,
}

impl HardwareMeasurement {
    pub fn validate(&self) -> Result<(), HardwareFactError> {
        text("measurement.instrument_id", &self.instrument_id, 256)?;
        optional_text("measurement.calibration_reference", self.calibration_reference.as_deref(), 512)?;
        text("measurement.method", &self.method, 1000)?;
        text("measurement.uncertainty", &self.uncertainty, 256)?;
        if let Some(t) = self.ambient_temperature_c {
            if !t.is_finite() || !(-80.0..=150.0).contains(&t) {
                return Err(HardwareFactError::InvalidMeasurement);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareAttestationReference {
    pub issuer_id: String,
    pub trust_policy_id: String,
    pub signature_digest: String,
}

impl HardwareAttestationReference {
    pub fn validate(&self) -> Result<(), HardwareFactError> {
        text("attestation.issuer_id", &self.issuer_id, 256)?;
        text("attestation.trust_policy_id", &self.trust_policy_id, 256)?;
        digest(&self.signature_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareFact {
    pub path: String,
    pub status: HardwareFactStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_class: Option<HardwareEvidenceClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<HardwareFactSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingested_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<HardwareFactReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement: Option<HardwareMeasurement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<HardwareAttestationReference>,
}

#[derive(Serialize)]
struct DigestBody<'a> {
    path: &'a str,
    status: HardwareFactStatus,
    evidence_class: &'a Option<HardwareEvidenceClass>,
    value: &'a Option<Value>,
    unit: &'a Option<String>,
    source: &'a Option<HardwareFactSource>,
    observed_at: &'a Option<String>,
    ingested_at: &'a Option<String>,
    valid_until: &'a Option<String>,
    reason_code: &'a Option<HardwareFactReasonCode>,
    reason: &'a Option<String>,
    measurement: &'a Option<HardwareMeasurement>,
    limitations: &'a Vec<String>,
    derived_from: &'a Vec<String>,
    attestation: &'a Option<HardwareAttestationReference>,
}

impl HardwareFact {
    pub fn observed(
        path: impl Into<String>,
        value: Value,
        unit: Option<String>,
        source: HardwareFactSource,
        observed_at: impl Into<String>,
    ) -> Result<Self, HardwareFactError> {
        Self {
            path: path.into(),
            status: HardwareFactStatus::Observed,
            evidence_class: Some(HardwareEvidenceClass::Observed),
            value: Some(value),
            unit,
            source: Some(source),
            observed_at: Some(observed_at.into()),
            ingested_at: None,
            valid_until: None,
            evidence_digest: None,
            reason_code: None,
            reason: None,
            measurement: None,
            limitations: Vec::new(),
            derived_from: Vec::new(),
            attestation: None,
        }.seal()
    }

    pub fn declared(
        path: impl Into<String>,
        value: Value,
        source: HardwareFactSource,
        observed_at: impl Into<String>,
        limitations: Vec<String>,
    ) -> Result<Self, HardwareFactError> {
        Self {
            path: path.into(),
            status: HardwareFactStatus::Observed,
            evidence_class: Some(HardwareEvidenceClass::Declared),
            value: Some(value),
            unit: None,
            source: Some(source),
            observed_at: Some(observed_at.into()),
            ingested_at: None,
            valid_until: None,
            evidence_digest: None,
            reason_code: None,
            reason: None,
            measurement: None,
            limitations,
            derived_from: Vec::new(),
            attestation: None,
        }.seal()
    }

    pub fn seal(mut self) -> Result<Self, HardwareFactError> {
        self.evidence_digest = None;
        self.validate_fields()?;
        self.evidence_digest = Some(self.calculate_digest()?);
        self.validate()?;
        Ok(self)
    }

    pub fn calculate_digest(&self) -> Result<String, HardwareFactError> {
        let body = DigestBody {
            path: &self.path,
            status: self.status,
            evidence_class: &self.evidence_class,
            value: &self.value,
            unit: &self.unit,
            source: &self.source,
            observed_at: &self.observed_at,
            ingested_at: &self.ingested_at,
            valid_until: &self.valid_until,
            reason_code: &self.reason_code,
            reason: &self.reason,
            measurement: &self.measurement,
            limitations: &self.limitations,
            derived_from: &self.derived_from,
            attestation: &self.attestation,
        };
        let bytes = serde_json::to_vec(&body).map_err(|_| HardwareFactError::Serialization)?;
        let mut h = Hasher::new();
        h.update(FACT_DOMAIN);
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
        Ok(h.finalize().to_hex().to_string())
    }

    pub fn validate(&self) -> Result<(), HardwareFactError> {
        self.validate_fields()?;
        match self.status {
            HardwareFactStatus::Observed | HardwareFactStatus::Derived | HardwareFactStatus::Stale => {
                let supplied = self.evidence_digest.as_deref().ok_or(HardwareFactError::MissingEvidenceDigest)?;
                digest(supplied)?;
                if supplied != self.calculate_digest()? {
                    return Err(HardwareFactError::EvidenceDigestMismatch);
                }
            }
            _ if self.evidence_digest.is_some() => return Err(HardwareFactError::UnexpectedEvidenceDigest),
            _ => {}
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), HardwareFactError> {
        fact_path(&self.path)?;
        optional_text("unit", self.unit.as_deref(), 64)?;

        for (name, value) in [
            ("observed_at", self.observed_at.as_deref()),
            ("ingested_at", self.ingested_at.as_deref()),
            ("valid_until", self.valid_until.as_deref()),
        ] {
            if let Some(value) = value { timestamp(name, value)?; }
        }
        if let (Some(observed), Some(until)) = (&self.observed_at, &self.valid_until) {
            if timestamp("valid_until", until)? <= timestamp("observed_at", observed)? {
                return Err(HardwareFactError::InvalidFreshnessWindow);
            }
        }

        match self.status {
            HardwareFactStatus::Observed => self.validate_known()?,
            HardwareFactStatus::Derived => {
                self.validate_known()?;
                if self.derived_from.is_empty() { return Err(HardwareFactError::MissingDerivationInputs); }
                if self.limitations.is_empty() { return Err(HardwareFactError::MissingLimitations); }
                for value in &self.derived_from { digest(value)?; }
            }
            HardwareFactStatus::Stale => {
                self.validate_known()?;
                if self.valid_until.is_none() { return Err(HardwareFactError::StaleWithoutValidityBoundary); }
                if self.reason_code != Some(HardwareFactReasonCode::StaleEvidence) { return Err(HardwareFactError::MissingStaleReasonCode); }
                text("reason", self.reason.as_deref().unwrap_or(""), 2000)?;
            }
            HardwareFactStatus::Unknown | HardwareFactStatus::Unavailable
            | HardwareFactStatus::PermissionDenied | HardwareFactStatus::Invalid => {
                if self.value.is_some() { return Err(HardwareFactError::ValueOnUnknownFact); }
                let code = self.reason_code.ok_or(HardwareFactError::MissingReasonCode)?;
                if !reason_matches_status(self.status, code) {
                    return Err(HardwareFactError::ReasonCodeStatusMismatch);
                }
                text("reason", self.reason.as_deref().unwrap_or(""), 2000)?;
            }
        }

        match self.evidence_class {
            Some(HardwareEvidenceClass::Measured) => {
                self.measurement.as_ref().ok_or(HardwareFactError::MissingMeasurement)?.validate()?;
            }
            _ if self.measurement.is_some() => return Err(HardwareFactError::UnexpectedMeasurement),
            _ => {}
        }
        match self.evidence_class {
            Some(HardwareEvidenceClass::Attested) => {
                if self.limitations.is_empty() { return Err(HardwareFactError::MissingLimitations); }
                self.attestation.as_ref().ok_or(HardwareFactError::MissingAttestation)?.validate()?;
            }
            _ if self.attestation.is_some() => return Err(HardwareFactError::UnexpectedAttestation),
            _ => {}
        }
        for item in &self.limitations { text("limitation", item, 1000)?; }
        Ok(())
    }

    fn validate_known(&self) -> Result<(), HardwareFactError> {
        if self.value.is_none() { return Err(HardwareFactError::MissingValue); }
        self.evidence_class.ok_or(HardwareFactError::MissingEvidenceClass)?;
        self.source.as_ref().ok_or(HardwareFactError::MissingSource)?.validate()?;
        timestamp("observed_at", self.observed_at.as_deref().unwrap_or(""))?;
        Ok(())
    }

    /// Validate freshness against an explicit trusted clock reading.
    /// A stale fact must actually be past valid_until; an expired observed fact
    /// must be explicitly transitioned to stale rather than silently treated current.
    pub fn validate_at(&self, now: &str) -> Result<(), HardwareFactError> {
        self.validate()?;
        let expired = self.is_stale_at(now)?;
        match self.status {
            HardwareFactStatus::Stale if !expired => Err(HardwareFactError::NotYetStale),
            HardwareFactStatus::Observed | HardwareFactStatus::Derived if expired => {
                Err(HardwareFactError::ExpiredFactNotMarkedStale)
            }
            _ => Ok(()),
        }
    }

    pub fn is_stale_at(&self, now: &str) -> Result<bool, HardwareFactError> {
        let now = timestamp("now", now)?;
        Ok(self.valid_until.as_deref().map(|until| timestamp("valid_until", until).map(|t| now > t)).transpose()?.unwrap_or(false))
    }

    pub fn mark_stale(mut self, now: &str, reason: impl Into<String>) -> Result<Self, HardwareFactError> {
        if !self.is_stale_at(now)? { return Err(HardwareFactError::NotYetStale); }
        self.status = HardwareFactStatus::Stale;
        self.reason_code = Some(HardwareFactReasonCode::StaleEvidence);
        self.reason = Some(reason.into());
        self.seal()
    }

    pub fn from_probe_result<T: Serialize>(
        path: impl Into<String>,
        result: ProbeResult<T>,
        observed_at: impl Into<String>,
    ) -> Result<Self, HardwareFactError> {
        let path = path.into();
        let observed_at = observed_at.into();
        match result {
            ProbeResult::Value { value, unit, source } => Self::observed(
                path, serde_json::to_value(value).map_err(|_| HardwareFactError::Serialization)?,
                unit, source, observed_at,
            ),
            ProbeResult::Unsupported { source, reason } => Self::absent(
                path, HardwareFactStatus::Unavailable, HardwareFactReasonCode::UnsupportedInterface, reason, Some(source)),
            ProbeResult::NotRun { source, reason } => Self::absent(
                path, HardwareFactStatus::Unknown, HardwareFactReasonCode::ProbeNotRun, reason, source),
            ProbeResult::PermissionDenied { source, reason } => Self::absent(
                path, HardwareFactStatus::PermissionDenied, HardwareFactReasonCode::PermissionDenied, reason, Some(source)),
            ProbeResult::Failed { source, reason } => Self::absent(
                path, HardwareFactStatus::Invalid, HardwareFactReasonCode::ProbeFailed, reason, Some(source)),
        }
    }

    fn absent(
        path: String, status: HardwareFactStatus, code: HardwareFactReasonCode,
        reason: String, source: Option<HardwareFactSource>,
    ) -> Result<Self, HardwareFactError> {
        let fact = Self {
            path, status, evidence_class: None, value: None, unit: None, source,
            observed_at: None, ingested_at: None, valid_until: None, evidence_digest: None,
            reason_code: Some(code), reason: Some(reason), measurement: None,
            limitations: Vec::new(), derived_from: Vec::new(), attestation: None,
        };
        fact.validate()?;
        Ok(fact)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProbeResult<T> {
    Value { value: T, unit: Option<String>, source: HardwareFactSource },
    Unsupported { source: HardwareFactSource, reason: String },
    NotRun { source: Option<HardwareFactSource>, reason: String },
    PermissionDenied { source: HardwareFactSource, reason: String },
    Failed { source: HardwareFactSource, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareAssetRole { Laptop, Workstation, HomeServer, Gateway }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareFactsFixture {
    pub fixture_kind: String,
    pub asset_role: HardwareAssetRole,
    pub facts: Vec<HardwareFact>,
}

impl HardwareFactsFixture {
    pub fn validate(&self) -> Result<(), HardwareFactError> {
        if !matches!(self.fixture_kind.as_str(), "synthetic" | "test") { return Err(HardwareFactError::InvalidFixtureKind); }
        if self.facts.is_empty() { return Err(HardwareFactError::EmptyFixture); }
        let mut paths = BTreeSet::new();
        for fact in &self.facts {
            fact.validate()?;
            if !paths.insert(fact.path.as_str()) { return Err(HardwareFactError::DuplicateFactPath(fact.path.clone())); }
        }
        Ok(())
    }
}

fn reason_matches_status(status: HardwareFactStatus, code: HardwareFactReasonCode) -> bool {
    match status {
        HardwareFactStatus::Unknown => matches!(code,
            HardwareFactReasonCode::ProbeNotRun |
            HardwareFactReasonCode::NotApplicable |
            HardwareFactReasonCode::ConflictingSources
        ),
        HardwareFactStatus::Unavailable => matches!(code,
            HardwareFactReasonCode::UnsupportedInterface |
            HardwareFactReasonCode::SourceUnavailable
        ),
        HardwareFactStatus::PermissionDenied => code == HardwareFactReasonCode::PermissionDenied,
        HardwareFactStatus::Invalid => matches!(code,
            HardwareFactReasonCode::ProbeFailed |
            HardwareFactReasonCode::ParseError |
            HardwareFactReasonCode::ConflictingSources
        ),
        _ => false,
    }
}

fn fact_path(value: &str) -> Result<(), HardwareFactError> {
    let valid = value.len() >= 3 && value.len() <= 256
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !value.contains("..") && !value.contains("//") && !value.ends_with('/');
    if valid { Ok(()) } else { Err(HardwareFactError::InvalidFactPath) }
}

fn text(name: &str, value: &str, max: usize) -> Result<(), HardwareFactError> {
    if value.trim().is_empty() || value.len() > max || value.contains('\\0') {
        Err(HardwareFactError::InvalidText(name.into()))
    } else { Ok(()) }
}

fn optional_text(name: &str, value: Option<&str>, max: usize) -> Result<(), HardwareFactError> {
    if let Some(value) = value { text(name, value, max)?; }
    Ok(())
}

fn digest(value: &str) -> Result<(), HardwareFactError> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else { Err(HardwareFactError::InvalidDigest) }
}

fn timestamp(name: &str, value: &str) -> Result<DateTime<chrono::FixedOffset>, HardwareFactError> {
    DateTime::parse_from_rfc3339(value).map_err(|_| HardwareFactError::InvalidTimestamp(name.into()))
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HardwareFactError {
    #[error("invalid hardware fact path")] InvalidFactPath,
    #[error("invalid text field: {0}")] InvalidText(String),
    #[error("invalid RFC3339 timestamp: {0}")] InvalidTimestamp(String),
    #[error("invalid physical measurement")] InvalidMeasurement,
    #[error("invalid fact freshness window")] InvalidFreshnessWindow,
    #[error("known fact is missing value")] MissingValue,
    #[error("known fact is missing evidence class")] MissingEvidenceClass,
    #[error("known fact is missing source")] MissingSource,
    #[error("known fact is missing observed_at")] MissingObservedAt,
    #[error("fact evidence digest is missing")] MissingEvidenceDigest,
    #[error("fact evidence digest does not match content")] EvidenceDigestMismatch,
    #[error("unknown fact must not contain an evidence digest")] UnexpectedEvidenceDigest,
    #[error("unknown fact must not contain a value")] ValueOnUnknownFact,
    #[error("fact requires a reason code")] MissingReasonCode,
    #[error("fact requires a human-readable reason")] MissingReason,
    #[error("reason code is inconsistent with MSP fact status")] ReasonCodeStatusMismatch,
    #[error("derived fact requires source evidence digests")] MissingDerivationInputs,
    #[error("derived or attested fact requires limitations")] MissingLimitations,
    #[error("measured fact requires a measurement receipt")] MissingMeasurement,
    #[error("non-measured fact cannot include measurement fields")] UnexpectedMeasurement,
    #[error("attested fact requires an attestation reference")] MissingAttestation,
    #[error("non-attested fact cannot include an attestation reference")] UnexpectedAttestation,
    #[error("stale fact requires a validity boundary")] StaleWithoutValidityBoundary,
    #[error("stale fact requires StaleEvidence reason code")] MissingStaleReasonCode,
    #[error("fact is not beyond its freshness boundary")] NotYetStale,
    #[error("known fact has expired but is not marked stale")] ExpiredFactNotMarkedStale,
    #[error("invalid lower-case hexadecimal evidence digest")] InvalidDigest,
    #[error("fixture kind must be synthetic or test")] InvalidFixtureKind,
    #[error("hardware fact fixture must contain facts")] EmptyFixture,
    #[error("duplicate hardware fact path")] DuplicateFactPath(String),
    #[error("hardware fact serialization failed")] Serialization,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source() -> HardwareFactSource {
        HardwareFactSource { interface: "linux.procfs".into(), version: "kernel-6.x".into(), method: "read cpu model".into() }
    }
    fn fact() -> HardwareFact {
        HardwareFact::observed("hardware.cpu.model", json!("AMD Ryzen 9"), None, source(), "2026-12-17T12:00:00Z").unwrap()
    }

    #[test] fn observed_fact_digest_validates() { fact().validate().unwrap(); }
    #[test] fn tampering_with_value_is_rejected() {
        let mut f = fact(); f.value = Some(json!("different"));
        assert_eq!(f.validate(), Err(HardwareFactError::EvidenceDigestMismatch));
    }
    #[test] fn a_measured_zero_is_not_an_unknown_value() {
        let f = HardwareFact::from_probe_result("hardware.power.battery_w",
            ProbeResult::Value { value: 0_u64, unit: Some("W".into()), source: source() },
            "2026-12-17T12:00:00Z").unwrap();
        assert_eq!(f.status, HardwareFactStatus::Observed);
        assert_eq!(f.value, Some(json!(0)));
    }
    #[test] fn probe_not_run_is_unknown_not_zero() {
        let f = HardwareFact::from_probe_result::<u64>("hardware.memory.ecc",
            ProbeResult::NotRun { source: None, reason: "not collected".into() },
            "2026-12-17T12:00:00Z").unwrap();
        assert_eq!(f.status, HardwareFactStatus::Unknown); assert_eq!(f.value, None);
    }
    #[test] fn unsupported_probe_is_unavailable() {
        let f = HardwareFact::from_probe_result::<bool>("hardware.storage.nvme.health",
            ProbeResult::Unsupported { source: source(), reason: "interface unsupported".into() },
            "2026-12-17T12:00:00Z").unwrap();
        assert_eq!(f.status, HardwareFactStatus::Unavailable);
    }
    #[test] fn permission_denied_is_not_unknown() {
        let f = HardwareFact::from_probe_result::<bool>("hardware.firmware.secure_boot",
            ProbeResult::PermissionDenied { source: source(), reason: "permission denied".into() },
            "2026-12-17T12:00:00Z").unwrap();
        assert_eq!(f.status, HardwareFactStatus::PermissionDenied);
    }
    #[test] fn mismatched_reason_code_and_status_is_rejected() {
        let f = HardwareFact::unavailable(
            "hardware.storage.nvme.health".into(),
            HardwareFactReasonCode::PermissionDenied,
            "permission denied".into(),
            Some(source()),
        ).unwrap_err();
        assert_eq!(f, HardwareFactError::ReasonCodeStatusMismatch);
    }

    #[test] fn failed_probe_is_invalid_not_empty() {
        let f = HardwareFact::from_probe_result::<String>("hardware.cpu.model",
            ProbeResult::Failed { source: source(), reason: "parse failed".into() },
            "2026-12-17T12:00:00Z").unwrap();
        assert_eq!(f.status, HardwareFactStatus::Invalid); assert_eq!(f.value, None);
    }
    #[test] fn measured_fact_with_instrument_metadata_validates() {
        let mut f = fact();
        f.evidence_class = Some(HardwareEvidenceClass::Measured);
        f.unit = Some("W".into());
        f.measurement = Some(HardwareMeasurement {
            instrument_id: "power-meter-01".into(),
            calibration_reference: Some("CAL-2026-001".into()),
            method: "Measure DC input for sixty seconds at steady workload.".into(),
            ambient_temperature_c: Some(22.5),
            duration_seconds: Some(60),
            uncertainty: "plus/minus 0.2 W".into(),
        });
        f.seal().unwrap().validate().unwrap();
    }

    #[test] fn attested_fact_with_trust_reference_validates() {
        let mut f = fact();
        f.evidence_class = Some(HardwareEvidenceClass::Attested);
        f.limitations.push("Attestation covers firmware state only; it does not prove physical component identity.".into());
        f.attestation = Some(HardwareAttestationReference {
            issuer_id: "urn:test:issuer".into(),
            trust_policy_id: "urn:test:policy:secure-boot-v1".into(),
            signature_digest: "b".repeat(64),
        });
        f.seal().unwrap().validate().unwrap();
    }

    #[test] fn measured_class_requires_instrument_receipt() {
        let mut f = fact(); f.evidence_class = Some(HardwareEvidenceClass::Measured);
        assert_eq!(f.seal(), Err(HardwareFactError::MissingMeasurement));
    }
    #[test] fn derived_class_requires_inputs_and_limitations() {
        let mut f = fact(); f.status = HardwareFactStatus::Derived;
        f.derived_from.push("a".repeat(64));
        assert_eq!(f.seal(), Err(HardwareFactError::MissingLimitations));
        f.limitations.push("derived from source facts".into()); f.seal().unwrap().validate().unwrap();
    }
    #[test] fn stale_only_after_valid_until() {
        let mut f = fact(); f.valid_until = Some("2026-12-17T12:01:00Z".into()); f = f.seal().unwrap();
        assert!(!f.is_stale_at("2026-12-17T12:00:30Z").unwrap());
        let stale = f.mark_stale("2026-12-17T12:02:00Z", "TTL elapsed").unwrap();
        assert_eq!(stale.status, HardwareFactStatus::Stale); stale.validate().unwrap();
    }
    #[test] fn validate_at_rejects_future_dated_stale_claim() {
        let mut f = fact();
        f.valid_until = Some("2026-12-17T13:00:00Z".into());
        f.status = HardwareFactStatus::Stale;
        f.reason_code = Some(HardwareFactReasonCode::StaleEvidence);
        f.reason = Some("claimed stale".into());
        let f = f.seal().unwrap();
        assert_eq!(f.validate_at("2026-12-17T12:30:00Z"), Err(HardwareFactError::NotYetStale));
    }

    #[test] fn validate_at_requires_expired_observed_fact_to_be_marked_stale() {
        let mut f = fact();
        f.valid_until = Some("2026-12-17T12:01:00Z".into());
        let f = f.seal().unwrap();
        assert_eq!(f.validate_at("2026-12-17T12:02:00Z"), Err(HardwareFactError::ExpiredFactNotMarkedStale));
    }

    #[test] fn invalid_timestamp_is_rejected() {
        let mut f = fact(); f.observed_at = Some("not-a-time".into());
        assert!(matches!(f.seal(), Err(HardwareFactError::InvalidTimestamp(_))));
    }
    #[test] fn invalid_fact_path_is_rejected() {
        let mut f = fact(); f.path = "hardware/../secret".into();
        assert_eq!(f.seal(), Err(HardwareFactError::InvalidFactPath));
    }
    #[test] fn fact_set_rejects_duplicate_paths() {
        let f = fact();
        let set = HardwareFactsFixture { fixture_kind: "synthetic".into(), asset_role: HardwareAssetRole::Workstation, facts: vec![f.clone(), f] };
        assert!(matches!(set.validate(), Err(HardwareFactError::DuplicateFactPath(_))));
    }
    #[test] fn unknown_fact_cannot_claim_value() {
        let mut f = fact(); f.status = HardwareFactStatus::Unknown; f.value = Some(json!(false));
        f.evidence_digest = None; f.evidence_class = None; f.source = None; f.observed_at = None;
        f.reason_code = Some(HardwareFactReasonCode::ProbeNotRun); f.reason = Some("not run".into());
        assert_eq!(f.validate(), Err(HardwareFactError::ValueOnUnknownFact));
    }
}
