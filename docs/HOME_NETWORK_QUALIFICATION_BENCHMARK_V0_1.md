# Home Network Qualification Benchmark v0.1

**Status:** proposed benchmark programme, not achieved results.

## Benchmark philosophy

The benchmark must measure policy correctness before throughput. A fast network that silently permits an unauthorized path is a failed system. Every allow case needs a corresponding deny control, every result must state the tested topology and router/switch/AP firmware, and IPv4/IPv6 must be measured separately.

## P0 — correctness and isolation

| Metric | Proposed target | Evidence |
|---|---:|---|
| Unauthorized inter-zone reachability | 0 successful flows in frozen negative-control corpus | Source/destination/transport/port test matrix |
| Required approved flows | 100% of explicitly permitted cases pass | Frozen positive-control corpus |
| IPv4/IPv6 policy parity | 100% equivalent outcomes for supported services | Dual-stack test matrix |
| WAN-initiated new connections | 0 successes absent an owner-authorized exception | External scanner + controlled probes |
| Management ingress from non-management zones | 0 successes | TCP/UDP/ICMP test cases |
| Guest-to-private/server/management access | 0 successes, apart from explicitly declared resolver | Host and service reachability tests |
| IoT-to-management/workstation access | 0 successes | Device-emulation and real-device tests |
| Lab-to-private/server/management access | 0 successes, except explicitly declared resolver | Disposable VM/namespace tests |
| Router UPnP/WPS/WAN admin | Disabled and independently observed | Router configuration + read-back |
| Wi-Fi security | WPA3-Personal preferred; WPA2-AES+PMF only for compatibility | AP config and client association evidence |
| Rule drift detection | 100% of injected critical changes detected | Configuration perturbation test |
| Rollback after failed apply | 100/100 injected failed transactions recover expected prior state | NixOS VM and disposable router tests |

## P0 — DNS, NTP and protocol escape testing

Test UDP/TCP 53, TCP/UDP 853, NTP UDP 123, IPv6 DNS/DoT/DoQ paths, hard-coded resolver IPs, VPN clients, split-tunnel routes and router-originated egress. The benchmark must include DNS-over-HTTPS caveats: ordinary HTTPS on TCP/443 is not distinguishable from DoH by port alone. An endpoint policy or tested resolver-specific gateway mechanism is required for stronger guarantees.

Do not claim “no DNS bypass” unless the test corpus covers browser DoH, OS secure DNS, DoT, DoQ, VPN tunnels, local proxies and alternate address families, with both positive and negative controls.

## P1 — availability, recovery and operations

| Metric | Proposed target | Measurement |
|---|---:|---|
| Router policy apply availability | No packet forwarding outage beyond measured maintenance window | Continuous probe during staged change |
| Failed policy change rollback | < 5 minutes to last known-good policy on local console | Timed fault injection |
| Router reboot/recovery | < 5 minutes to basic gateway/DNS service, target-dependent | Power-cycle/recovery drill |
| DHCP renew after policy update | 100% of managed test clients renew successfully | Per-VLAN lease checks |
| IPv6 router advertisement consistency | No leaked/duplicate RA across VLANs | Packet metadata capture in isolated lab |
| 30-day service availability | ≥ 99.9% for gateway, DNS and DHCP (excluding ISP outages) | Local synthetic probes |
| Backup restoration | RPO ≤ 24 h; RTO ≤ 4 h for home server baseline | Full restore exercise |
| Firmware support | No router/AP/switch beyond vendor security-support end date | Inventory and vendor support record |

These are proposed targets. They are not claimed as universally suitable for every ISP, topology or device.

## P1 — performance and quality of experience

Test wired baseline versus enabled segmentation/firewall policy. Record line rate, packet size, queueing discipline, CPU, offload mode, NAT, VPN, firmware, switch model and cable category.

| Metric | Proposed target |
|---|---:|
| Wired forwarding throughput | ≥ 90% of the same hardware's unfiltered baseline at tested packet sizes |
| Segmentation overhead | ≤ 5% throughput loss in equivalent hardware/configuration tests |
| LAN p95 latency increase | ≤ 1 ms under low load on a wired local path |
| Packet loss under normal load | ≤ 0.1% on local wired test path |
| VPN throughput | Report absolute throughput and percentage of non-VPN baseline; no universal floor until hardware is selected |
| Wi-Fi performance | Compare by band, channel width, client and distance; no single advertised PHY rate accepted as benchmark |
| Bufferbloat | Measure unloaded/loaded latency and packet loss; compare CAKE/fq_codel to unshaped baseline |

The router may need hardware acceleration for high-throughput NAT, VLAN and VPN paths. Any offload mechanism must preserve the intended policy; measure policy enforcement on accelerated and non-accelerated paths.

## P2 — adversarial and resilience tests

- Malformed VLAN tags, native/untagged VLAN leakage and misconfigured trunks.
- IPv6 RA spoofing, rogue DHCPv6, neighbor discovery anomalies and extension-header edge cases.
- Switch/AP reboot, router process crash, controller unavailability and stale configuration.
- Configuration fork, replayed policy, duplicate VLAN, overlapping prefixes and router firmware rollback.
- DNS server loss, NTP loss, WAN failover and ISP prefix renumbering.
- IoT device compromise simulation and lateral movement attempts.
- Management plane credential compromise tabletop; prove recovery path does not depend on the compromised LAN.

## Comparison baseline

Commercial gateway platforms already provide VLAN segmentation, zone-based policies, application/port matching, return-traffic handling, IPv4/IPv6 controls and flow visibility. UniFi documents a Zone-Based Firewall with a zone matrix and policy controls; OPNsense documents VLAN-based network isolation and inter-VLAN firewall routing. Nixward should not claim a new firewall primitive. Its proposed differentiation is a typed, portable, explainable profile with deterministic validation, explicit trust boundaries, target read-back receipts, owner-authorized change transactions and reproducible negative-control tests.

Sources: [UniFi Zone-Based Firewalls](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi); [UniFi network/client isolation](https://help.ui.com/hc/en-us/articles/18965560820247-Implementing-Network-and-Client-Isolation-in-UniFi); [OPNsense VLAN and LAGG setup](https://docs.opnsense.org/manual/how-tos/vlan_and_lagg.html).

## Reporting requirements

Every public benchmark report must include exact hardware/firmware/ISP topology; a machine-readable policy profile; a frozen test corpus; positive and negative test IDs; exact IPv4/IPv6 coverage; at least five repetitions for performance; median/p95/p99; process and system memory; CPU and offload state; and raw evidence digests. Report test omissions explicitly. A successful simulation is not physical deployment evidence.
