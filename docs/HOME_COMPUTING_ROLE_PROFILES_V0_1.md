# Luminous Home Computing Role Profiles v0.1

**Purpose:** define interoperable laptop, desktop/workstation, home-server and gateway roles before selecting a bill of materials. This is a requirements baseline, not a purchase list or qualified design.

## Paradigm shift: design around roles and lifecycle, not product categories

The same physical platform should be described by its role, capability envelope, trust boundary, expected duty cycle, repair plan and measured behavior. “Laptop”, “desktop” and “server” become deployment roles with different requirements, not three unrelated brands or configuration forks.

Every role should have a machine contract containing:

- CPU ISA/model/microcode and supported virtualization features.
- RAM capacity, topology and ECC support/observed status.
- GPU/accelerator, PCIe generation/lanes, driver stack and power envelope.
- Storage devices, interfaces, endurance/health, encryption and recovery topology.
- Wired/wireless networking, supported rates, radio firmware and segmentation membership.
- TPM, measured boot, Secure Boot and firmware update state where supported.
- Idle/sustained power, thermal limits, fan behavior, acoustic measurements and throttling behavior.
- Exact physical dimensions, mass, connectors, mounting points, service access and replaceable parts.
- Evidence provenance, component serial/lot identity, compatibility and maintenance history.

Unknown hardware capability must remain unknown; it cannot be inferred from model marketing text. Nixward's installer `HardwareProfile` is already a starting point, but it must grow into a versioned observation contract with source, time, confidence and exact hardware evidence.

## Four reference roles

### 1. Mobile laptop

**Workload:** development, administration, field work, documentation and limited local inference.

Requirements: encrypted storage; TPM/Secure Boot evidence when available; suspend/resume reliability; battery health and replacement procedure; thermal and acoustic measurements; Wi-Fi security; no WAN-initiated administration; offline recovery media; external monitor/dock compatibility; replaceable SSD and (where the selected platform allows) RAM, battery, keyboard, Wi-Fi and display.

Benchmarks: battery runtime on a declared workload; idle/sustained power; performance per watt; resume success; thermals after 30/60/120 minutes; fan noise; Wi-Fi roaming and packet loss; repair time; part availability; restore time.

### 2. Desktop / engineering workstation

**Workload:** Rust/Nix development, CAD, simulation, rendering, local AI inference, security research and electronics design.

Requirements: upgradeable RAM/PCIe/GPU; thermal headroom; replaceable PSU/fans/storage/NIC; separate Lab and Workstations network identities; disposable VMs/containers; exact GPU/driver compatibility; backup of source and design assets; no dependency on cloud services for core development.

Benchmarks: sustained compile time; CAD rebuild/render time; GPU model throughput and VRAM fit; simulation accuracy as well as speed; sustained thermal performance; energy per task; idle power; noise; repairability; component compatibility; clean recovery from failed updates.

### 3. Home server

**Workload:** storage, backups, home automation, local model services, media, build runners and internal infrastructure.

Requirements: ECC preferred where supported; documented storage redundancy and backup are separate; UPS signaling; power-loss recovery; out-of-band management isolated to the Management zone; no public admin ports; service-specific inter-zone policies; secure firmware support; replaceable drives/fans/PSU/NIC; tested restore.

Benchmarks: full restore RTO/RPO; scrub/resilver/recovery; power-failure behavior; sustained storage throughput and latency; SMART/NVMe health; power draw; thermal and fan behavior; service availability; backup integrity; VLAN and service isolation.

### 4. Gateway / network appliance

**Workload:** routing, firewall, VLANs, DNS/NTP, VPN and monitoring.

Requirements: supported firmware lifecycle; IPv4/IPv6 firewall parity; 802.1Q VLAN support; adequate CPU/crypto throughput; reliable NICs; WPA3-Personal and PMF on APs; local console recovery; no cloud-only critical configuration; WAN management off; UPnP/WPS off; configuration export and restore; observable firewall counters without payload capture.

Benchmarks: policy correctness, VLAN trunk isolation, IPv6 parity, throughput by packet size, VPN throughput, loaded latency, firewall fail-closed behavior, reboot/recovery time, firmware rollback resistance and 30-day uptime.

## Manufacture/repair strategy

The long-term aspiration to manufacture and repair every layer is better approached as a staged capability ladder:

1. **Repair and refurbish:** cleaning, diagnostics, board swaps, storage replacement, keyboard/display/battery/fan replacement, rework only within qualified processes.
2. **Mechanical fabrication:** enclosures, brackets, cable guides, heatsink mounts, rack systems, fan ducts, test fixtures and non-safety-critical parts. Use CAD plus dimensional inspection and documented material/process control.
3. **Electronics assembly:** cables, harnesses, front panels, simple power distribution and low-risk PCBs. Use independent electrical inspection, ESD controls and test fixtures.
4. **Custom PCB design:** begin with low-voltage, non-safety-critical interface/controller boards; use qualified PCB fabrication/assembly partners and independent DFM/DFT review.
5. **Advanced components:** initially source CPUs, DRAM, NAND, RF chipsets, power semiconductors and battery cells from qualified suppliers. Do not attempt home-scale semiconductor fabrication or battery-cell chemistry as a near-term programme; the capital, process control, chemistry and safety requirements are fundamentally different.

The differentiated capability is not “we make every component.” It is the ability to repair, replace, trace, test and independently reproduce the complete system with documented evidence and supplier substitution freedom.

## Commonality and repairability metrics

- Standard fastener family count and tool count.
- Replaceable module count and percentage of BOM replaceable without soldering.
- Mean time to diagnose and repair for common failure classes.
- Parts availability age and number of qualified second sources.
- Percentage of BOM with public dimensions, electrical/thermal limits and service documentation.
- Repair success rate and post-repair verification pass rate.
- Component provenance completeness and known-lot recall closure within a declared supplier boundary.
- System energy per representative workload and lifecycle cost per year.

The first physical prototype should use qualified off-the-shelf compute/memory/storage and focus our manufacturing work on enclosure, cooling, power distribution, cable systems, repair process and verification fixtures.
