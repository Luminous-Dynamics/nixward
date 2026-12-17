# Luminous hardware qualification benchmark v0.1

**Status:** proposed research benchmark; no physical test results claimed.

## Compare by role, not by a single synthetic score

Laptop, workstation, server and gateway workloads are different. Publish raw metrics and test conditions rather than an opaque composite “performance” score. Correctness and evidence quality are gates; only then compare speed, energy, thermals and repair cost.

## Required benchmark protocol

Every run records: exact asset alias, CPU/GPU/firmware/kernel/driver versions, RAM topology/ECC status, storage/controller/firmware, workload version/commit, configuration digest, ambient temperature, instrument IDs/calibration, duration, sample interval, power source, network topology and any degraded/missing measurement. Use at least five repeated runs for stable metrics; publish median, p95, spread and failed runs. Benchmark scripts must be versioned and runnable offline.

## Laptop

- Battery discharge/runtime for a frozen office, compile, video and light inference workload; report measured watt-hours, battery full/design capacity and cycles.
- Idle/suspend/resume success, wake latency, battery drain in suspend, Wi-Fi roaming and local packet loss.
- CPU/GPU performance over 30/60/120-minute sustained loads; record temperature, frequency, power and throttling.
- Repair test: replace SSD/battery/fan/keyboard/display where platform supports replacement; record time, tools, part availability and post-repair tests.

## Workstation

- Rust incremental and clean builds; report wall time, CPU energy, peak RAM and cache state.
- CAD regeneration/render and mesh validation with pinned model, solver, units and tolerance; report geometric deviation as well as runtime.
- Local AI inference: tokens/s, first-token latency, model/context/quantization, VRAM/RAM use, quality test result, watts and thermal throttling.
- GPU compute and memory bandwidth tests; separate synthetic peak from representative workloads.
- Repair and upgrade: GPU/PSU/fan/storage/RAM/NIC swap, compatibility verification and rollback.

## Home server

- Storage throughput/IOPS/latency by block size and queue depth; scrub, rebuild/resilver, SMART/NVMe health trends and power-loss recovery.
- Backup restore: RPO/RTO from cold restore, content verification and application-level recovery; redundancy alone is not counted as backup.
- Service availability, tail latency, CPU/RAM pressure and power draw across idle/typical/peak loads.
- UPS signaling, graceful shutdown, boot recovery, filesystem consistency and data integrity under injected outage.

## Gateway

- Firewall correctness first: frozen allowed/denied flow matrix across VLANs, IPv4/IPv6, stateful return paths, DNS/NTP and management plane.
- Throughput and packets/s at 64, 128, 256, 512 and 1500-byte packets; record CPU, offload mode, NAT and flow policy.
- Loaded/unloaded p50/p95/p99 latency, packet loss, jitter and bufferbloat; compare CAKE/fq_codel and unshaped baseline where supported.
- VPN throughput and CPU cost; IPv6 parity; fail-closed behavior after router/AP/switch process restart and policy rollback.

## Repair/manufacturing

- First-pass yield and post-repair verification pass rate.
- Mean time to diagnose/repair, tool count, fastener families, replaceable BOM fraction and independent part-source count.
- Dimensional capability: calibrated gauges, measurement uncertainty, GR&R where appropriate and first-article inspection.
- Thermal/power: steady-state and transient results with recorded ambient and calibrated instrumentation.
- Lifecycle traceability: component substitution, repair, split/merge, removal/replacement and bounded recall query correctness.

## Competitive baseline

Commercial systems already have advanced firmware management, Redfish, NVMe health reporting, server/platform telemetry, VLAN segmentation and hardware-specific benchmark suites. Open Compute Project specifications span server chassis, components, electrical/mechanical interfaces, management, debug and test, and lifecycle operations. Nixward should not claim to replace these standards or supplier tools. Its potential differentiation is the common evidence envelope, role-based qualification, explicit unknown/failure semantics, repair/replaceability metrics, owner-controlled configuration, and portable reproducible tests.

## Proposed quality gates

- Zero false passes for mandatory security/safety facts in the frozen negative corpus.
- Zero missing values silently converted to zero or false.
- 100% mandatory facts tied to collector, source, time and digest.
- 100% physical measurements tied to instrument/method and uncertainty.
- Zero successful unauthorized network flows in frozen zone tests.
- 100% cold-restore checks pass for the declared backup scope.
- Repairability claims require observed disassembly/repair evidence; parts lists are not enough.

No benchmark result is claimed until the test environment, hardware and scripts are pinned and the raw measurement records are published.