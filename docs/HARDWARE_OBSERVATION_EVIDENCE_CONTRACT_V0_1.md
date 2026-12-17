# Nixward Hardware Fact Profile for MSP Observation v0.1

**Status:** typed Rust fact layer, design contract and synthetic example; no new live hardware probe, qualification decision or host mutation is implemented.

## 1. Problem statement

The current `HardwareObserver` reads Linux `/proc/cpuinfo`, `/proc/meminfo`, `/proc/loadavg`, `lspci` and `df`. This is a useful starting inventory, but several paths currently map unavailable, malformed or uncollected data to empty strings, empty vectors or numeric zero. A missing value can therefore be mistaken for a measured absence or a real zero. The current `HardwareInfo` also does not bind each fact to its source, collection time, collector version or evidence artifact.

The next step is not another monolithic hardware database or a second observation envelope. It is a hardware-fact namespace carried inside the existing MSP read-only observation envelope (`machine_id`, `source_id`, `source_epoch`, `sequence`, source/ingest timestamps, and envelope digest). The existing MSP Observation Contract remains authoritative for identity, tenant binding, freshness, sequencing, redaction and the read-only boundary. This profile only standardizes hardware-specific fact paths and their evidence semantics; observing a machine does not authorize changing it.

## 2. Core paradigm shift: unknown is a first-class state

Every hardware fact uses the MSP `status` vocabulary and adds a distinct `evidence_class` for how the claim was established. It does not invent a competing top-level status system. The MSP statuses remain exactly as defined by the parent contract:

- `observed`: a source returned a value.
- `derived`: a value was calculated from explicitly referenced source facts.
- `unknown`: no reliable value is currently available.
- `stale`: a previous value exists but is outside its fact-specific freshness policy.
- `unavailable`: the source/interface could not be reached or queried.
- `permission_denied`: collection was blocked by permission policy.
- `invalid`: parsing, schema validation or evidence integrity failed.

The hardware sub-profile additionally records `evidence_class`: `declared`, `observed`, `measured` or `attested`. A derived fact remains `status=derived` and cites all input evidence digests. Conditions such as unsupported interface, probe-not-run, not-applicable and conflicting-sources are explicit `reason_code` values; they do not create a competing top-level MSP status vocabulary.

These states are not interchangeable. In particular, a missing ECC result is not `ECC=false`, an unavailable power sensor is not `0 W`, no detected GPU is not proof that no accelerator exists, and an uncollected NVMe health log is not a healthy drive.

A qualification engine must return:

- `pass` only when all mandatory requirements have current evidence of adequate class;
- `incomplete` when mandatory evidence is unknown, unsupported, failed, stale or conflicting;
- `fail` when an adequately evidenced fact violates a mandatory requirement.

A vendor datasheet or owner declaration may support planning, but it cannot substitute for direct observation or instrument measurement where the requirement calls for those classes.

## 3. Evidence envelope

The schema and fixture define one hardware fact object intended for the existing MSP `observations` array. It does not redefine MSP machine identity, tenant binding, source epoch, sequence, event/ingest timestamps or envelope digest. Asset role is carried as a namespaced observation and must not be inferred from a marketing product name. Each fact carries:

- a stable, namespaced hardware fact path;
- the exact MSP status and hardware evidence class;
- value and unit when known;
- exact source interface, source version and method;
- source observation time, optional freshness boundary, and evidence digest;
- measurement instrument, calibration and uncertainty metadata for physical measurements;
- reason code and explanation for unknown/unavailable/permission-denied/invalid/stale cases.

Suggested evidence classes:

| Class | Example source | What it establishes | What it does not establish |
|---|---|---|---|
| `declared` | Owner choice, vendor datasheet, supplier document | A party made a versioned claim | That the claim matches the installed hardware |
| `observed` | procfs, sysfs, PCI configuration, SMBIOS, firmware inventory, Redfish | A named collector observed a value through an interface | Physical accuracy beyond the source/interface's limits |
| `measured` | Calibrated power meter, thermocouple, dimensional gauge, acoustic meter | A physical measurement under a declared procedure | General performance outside that setup or uncertainty |
| `attested` | Verified TPM/firmware/secure-boot evidence, signed vendor/issuer artifact | A cryptographically checked statement under a named trust policy | That every other fact about the machine is true |

Every artifact digest covers exact source bytes or a separately versioned canonical evidence representation. The Rust implementation uses a domain-separated BLAKE3 digest over a fixed serde serialization payload; it is not RFC 8785 or a cross-language signature format. A digest alone is not an authenticated identity or proof of physical truth. Raw evidence may contain serials, MACs, usernames or topology; default exports should use an opaque asset alias and redact those fields unless a scoped authorized workflow needs them.

## 4. Standards and interfaces: reuse before inventing

| Domain | Existing interface/standard | Nixward integration approach |
|---|---|---|
| Firmware inventory and boot | UEFI 2.11; UEFI Platform Initialization 1.10 (July 2026) | Preserve firmware vendor/version, Secure Boot state, boot mode and source evidence; do not infer attestation from a firmware version string. |
| Server out-of-band management | DMTF Redfish; current DMTF Data Model 2026.1 and Registry 2026.2 references | Optional server/gateway adapter for inventory, firmware, power, thermal, memory and NIC state where a BMC exposes Redfish. Do not require Redfish on laptops. |
| Storage | NVMe 2.4 specification set (August 4, 2026), NVMe Identify and health log; ATA SMART where relevant | Capture namespace/controller identity, capacity, firmware, health/temperature/media errors and source. Avoid treating a single health percentage as remaining-life truth. |
| OS-visible hardware | Linux procfs/sysfs, PCI IDs, EDAC, hwmon, power_supply, ethtool | Extend the current observer with per-fact source/status, units, timestamps and probe result. Do not flatten unsupported probes to zero. |
| Server mechanical architecture | Open Compute Project Server specifications | Use as a modularity/service-interface reference for server chassis, sleds, risers, NICs and testability; not as a laptop or home-server requirement. |
| Power and thermal behavior | ACPI, hwmon, power_supply, calibrated external instruments | Distinguish OS-estimated telemetry from external physical measurement and record workload, ambient conditions, sensor calibration and uncertainty. |

Redfish is an established management interface; Nixward should not claim to invent server hardware inventory. The opportunity is to combine heterogeneous interfaces into a role-aware, evidence-qualified asset record without hiding source limitations. The OCP server project explicitly covers chassis/sleds, components, electrical/mechanical interfaces, management, debug and test, including manufacturing and decommissioning lifecycle concerns.

## 5. Role-specific observation requirements

### Mobile laptop

Minimum evidence candidate set: CPU/ISA, memory topology, GPU/VRAM where present, storage model/firmware/health, Wi-Fi chipset/firmware, battery design/full charge capacity and cycle count, AC/battery power, thermal sensors, suspend/resume outcomes, TPM/Secure Boot state, and replaceability/service documentation for battery, SSD, keyboard, display and fans where applicable.

### Desktop / engineering workstation

Minimum evidence candidate set: CPU model/ISA/threads, memory capacity/topology/ECC evidence, GPU model/VRAM/driver/PCIe link, NVMe/SATA inventory and health, NIC model/driver/firmware/link, idle and sustained power, thermal throttling under a declared compile/CAD/inference workload, cooling/fan state, and serviceability for PSU, GPU, fans, storage and memory.

### Home server

Minimum evidence candidate set: CPU/memory/ECC, storage device identity/health/endurance and controller topology, NIC count/driver/firmware, BMC/Redfish availability where present, UPS status and shutdown signaling, power-loss behavior, idle/sustained power, thermals, secure boot/firmware support lifecycle and verified backup/restore receipts. Redundancy is not backup; resilver/scrub/recovery must be tested separately.

### Network gateway

Minimum evidence candidate set: NIC count/model/driver/firmware, VLAN offload behavior, IPv4/IPv6 support, firewall backend and observed policy counters, AP radio/security/PMF, firmware support/EOL, WAN/LAN throughput by packet size, VPN throughput, loaded latency/bufferbloat, and a local recovery path that does not depend on the LAN being repaired.

## 6. Measurement and evidence discipline

- Record the collector build digest, method, exact source interface, time, unit and hardware/firmware identity scope for every fact.
- Distinguish actual observation from a vendor declaration and an instrumented measurement.
- For physical metrics, record instrument ID, calibration/verification date, uncertainty, ambient conditions, workload, duration, sample interval and raw artifact digest.
- Use stable asset aliases. Do not place serial numbers, MAC addresses or owner identity into public logs by default.
- Missing sensor, failed command, permission denied, unsupported interface, not-collected probe and not-applicable property must each remain distinct using MSP status plus a hardware `reason_code`.
- Conflicting sources stay unresolved as `status=invalid` with `reason_code=conflicting-sources` until a documented conflict policy selects a source or requests a measurement.
- Never use Symthaea confidence or an LLM-generated explanation to convert unknown data to known or to satisfy a security/safety requirement.

## 7. Repair and manufacture evidence

The asset contract should eventually reference a component tree/BOM with each item's manufacturer, part number, revision, declared compatibility, replacement status, source evidence and lifecycle events. Do not publish serials by default. Repair records need before/after observations and verification receipts; a successful parts swap alone is not proof of correct function.

Proposed repairability metrics:

- mean time to diagnose and repair by failure class;
- percent of replaceable BOM components serviceable without soldering;
- tool count and fastener families;
- replacement part availability and number of independent qualified sources;
- first-time fix and post-repair test pass rates;
- time-to-restore and verified data recovery;
- fraction of critical claims with observed/measured evidence rather than declarations;
- known-lot traceability and recall closure within an explicitly declared supplier boundary.

Manufacturing should proceed in stages: repair/refurbish, mechanical parts and fixtures, harnesses and low-voltage assemblies, low-risk PCB design with qualified fabrication partners, then progressively more complex assemblies. CPU, DRAM, NAND, radio silicon and battery cells should be sourced from qualified suppliers initially; home-scale semiconductor fabs and battery chemistry are not a near-term realistic target.

## 8. Proposed benchmark gates (not achieved)

| Benchmark | Initial target | Required evidence |
|---|---:|---|
| Unknown-state correctness | 100% of unavailable/failed probes remain non-numeric unknown/failure states | Fault-injected missing tools, permission denial, malformed sysfs and unsupported sensors |
| Provenance completeness | 100% of emitted facts have source and collection time; 100% measured facts have instrument/method metadata | Schema validation and frozen fixture corpus |
| Cross-collector agreement | 100% agreement for exact identifiers/units after normalization; all disagreements surfaced | Two independent collectors, frozen fixtures and discrepancy report |
| Freshness handling | 100% stale mandatory facts block qualification | Time-skew/freshness negative tests |
| Role qualification | Zero false passes on a frozen set of hard-negative assets | Role-specific positive/negative corpus reviewed by hardware engineers |
| Inventory stability | 99.9% same-state digest stability across identical snapshots; all true changes detected | Repeated captures with controlled hardware/config changes |
| Repair verification | 100% required post-repair tests pass before a component is marked recovered | Controlled fault-injection and repair receipts |
| Laptop battery | Report Wh, workload, ambient, brightness, radios and runtime; no universal runtime threshold until device/workload fixed | Calibrated discharge test and repeated runs |
| Workstation | Compile/CAD/inference throughput, performance/W, VRAM use and thermals; no single benchmark substitutes for all | Pinned versions and repeatable workload scripts |
| Server | RPO/RTO measured by restore, scrub/resilver and power-loss tests | Cold backup restore and controlled outage |
| Gateway | IPv4/IPv6 parity, zero unauthorized zone paths, throughput by packet size, p95 latency and bufferbloat | Disposable VM/network lab and physical gateway later |

## 9. Implementation sequence

1. Keep the existing `HardwareObserver` read-only; first introduce explicit fact status and source metadata around its outputs without changing mutation authority.
2. Add probe adapters incrementally: sysfs/power_supply/hwmon, PCI/driver, NVMe/SMART, EDAC, SMBIOS/UEFI, Redfish and physical instrument imports.
3. Add the versioned role-contract evaluator with three results: pass, incomplete, fail. Unknown/stale/conflicting mandatory evidence can never pass.
4. Add fixtures and fault injection for unavailable/unsupported/permission-denied/malformed observations.
5. Connect repair/lifecycle facts to the existing manufacturing evidence system through versioned adapters; do not duplicate its BOM or traceability kernel.
6. Only after read-only observation is proven, bind a hardware change or repair action to the existing Nixward owner-authorized transaction and read-back receipt.

No host mutation, firmware write, storage format, hardware qualification or repair action is authorized by this contract.

## 10. References

- Existing Nixward [MSP Read-Only Observation Contract](MSP_OBSERVATION_CONTRACT_V0_1.md) is the authoritative outer envelope and trust boundary.
- [DMTF Redfish Data Model 2026.1](https://redfish.dmtf.org/schemas/DSP0268_2026.1.html) and [Redfish Registries 2026.2](https://redfish.dmtf.org/registries/v1/DSP8011_2026.2.html).
- [UEFI specifications](https://uefi.org/specifications), including UEFI 2.11 and Platform Initialization 1.10 (July 2026).
- [NVM Express specifications](https://nvmexpress.org/specifications/), NVMe set 2.4 (August 4, 2026), including the [NVMe over PCIe transport specification](https://nvmexpress.org/specification/nvme-over-pcie-transport-specification/).
- [Open Compute Project Server](https://www.opencompute.org/projects/server/) specifications.