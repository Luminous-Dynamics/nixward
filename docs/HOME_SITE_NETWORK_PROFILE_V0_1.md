# Nixward Home/Site Network Profile v0.1

**Status:** typed intent and validation contract; no firewall renderer, activation or production qualification is included.

## Purpose and architectural boundary

Nixward already has `NetworkCovenant`, which models workload identities, capabilities, leases and cgroup/BPF enforcement. The home/site profile is a separate layer: it models the trust boundaries between physical/logical site zones. It does not replace workload-level capabilities and does not issue machine-mutation authority.

The architecture is:

```text
Site intent (this profile)
  ├── zones, VLANs, IPv4/IPv6 prefixes
  ├── explicit inter-zone flows and service purpose
  └── router/Wi-Fi baseline requirements
           ↓
Nixward validation + conflict report + deterministic digest
           ↓
Future backend adapters (nftables / router APIs / switch ACLs)
           ↓
Read-back observation + negative-control runtime tests
           ↓
Exact ChangePlan + owner authorization + rollback-bound activation
```

The current increment stops after validation and digest. It never writes router state, NixOS networking configuration, nftables rules, VLAN configuration, Wi-Fi settings or firewall policy. A valid profile is not evidence that the target device implements it.

## Reference zone topology

| Zone | Intended members | Default trust |
|---|---|---|
| Management | Router/switch/AP administration and recovery hosts | High; management protocols only |
| Trusted | Personal, trusted mobile devices | User-controlled |
| Workstations | Laptops and desktops used for development/work | User-controlled; least privilege to servers |
| Servers | Home server, resolver, backup and internal services | Service-specific access only |
| IoT | Cameras, TVs, assistants, appliances | Isolated; only approved resolver and named server services |
| Guest | Visitors and unmanaged devices | Isolated; internet + local resolver only |
| Lab | Disposable VMs, test boards, untrusted firmware and experiments | Isolated; internet + local resolver only |
| WAN | ISP/uplink interface | Untrusted; no new inbound flows |

The sample fixture uses separate VLAN IDs and non-overlapping RFC1918/ULA prefixes. These are example values, not target-host assignments. Real deployments must avoid overlap with VPN routes, ISP delegated prefixes, upstream modems and other sites.

## Router baseline represented in the profile

The typed contract requires:

- Router administration over WAN disabled.
- UPnP/automatic port mapping disabled.
- WPS disabled.
- Automatic security updates declared enabled (target-side state still needs independent observation).
- Wi-Fi mode explicitly selected as WPA3-only, WPA2-AES with protected management frames, or wired-only.
- Protected management frames enabled whenever Wi-Fi SSIDs are declared.
- SSIDs are unique and associated with a single declared site zone.
- Router input, inter-zone forwarding and WAN-initiated forwarding default to deny.
- IPv6 is either explicitly enforced with a prefix and equivalent policy for every internal zone, or explicitly disabled. A declaration of disabled IPv6 is not sufficient: future target evidence must show that router advertisements, DHCPv6 and IPv6 forwarding are actually disabled.

These choices align with the minimum home-network guidance from NSA (primary, guest and IoT segmentation; WPA3 or WPA2 with protected management frames; IPv6 firewall parity) and the product cybersecurity outcomes in NIST IR 8425A. They do not constitute NIST or NSA compliance certification. [NSA home network guidance](https://media.defense.gov/2023/Feb/22/2003165170/-1/-1/0/CSI_BEST_PRACTICES_FOR_SECURING_YOUR_HOME_NETWORK.PDF); [NIST IR 8425A](https://doi.org/10.6028/NIST.IR.8425A).

## DNS and time policy

The profile supports explicit flows to a designated internal resolver/time service:

- DNS over TCP/UDP 53.
- DNS-over-TLS over TCP/853.
- DNS-over-QUIC over UDP/853.
- NTP over UDP/123.
- Only the designated resolver/time service may use the corresponding upstream WAN ports, including upstream DNS-over-TLS/QUIC.
- Generic WAN egress/update rules may not include 53, 123 or 853.

**Important limitation:** DNS-over-HTTPS commonly uses ordinary HTTPS on TCP/443. A layer-3/4 zone policy cannot reliably distinguish it from other HTTPS. The profile therefore does not claim to prevent all DNS bypass. If enforcing a local resolver is required, managed endpoints need their own DNS/DoH policy, browser/device policy or a resolver-aware gateway with a tested destination policy. Do not claim complete DNS control based only on blocking ports 53 and 853.

## Flow rules

Every declared flow has a stable identifier, source zone, destination zone, transport, explicit destination port ranges and human-readable purpose. Same-zone services are outside this inter-zone profile and belong to host/service policy. Overlapping port ranges are rejected. `HomeService` is limited to server-zone destinations. Guest and Lab may reach only resolver services and explicitly scoped WAN egress. IoT may additionally reach explicitly scoped services in the Servers zone. Only Management can originate flows to the Management zone. A flow originating from WAN is always rejected by this contract.

The contract intentionally does not model stateful return traffic, DHCPv4/v6, router advertisements, neighbor discovery, ICMPv6 path-MTU signaling, multicast DNS reflection, VPN tunnels, captive portals or layer-2 switch ACLs yet. A renderer must not silently invent these rules. They need a versioned control-plane extension, explicit tests and a compatibility review before activation.

## Integrity and authority

- The profile digest binds the complete validated policy representation using a versioned BLAKE3 domain and deterministic Rust `serde_json` struct/BTreeMap ordering. It is an internal versioned digest, not a cross-language canonical JSON signature format; cross-runtime profiles need a separately specified canonicalization layer.
- Validation is pure and deterministic; it has no networking or filesystem side effects.
- Symthaea/reasoning authority must be `none`.
- Payload capture is forbidden by this baseline.
- No digest or successful validation proves router identity, installed firmware, actual VLAN isolation, physical port assignments, wireless encryption or firewall runtime behavior.
- Activation must remain a Nixward System Transaction with exact target binding, explicit owner authorization, pre-change snapshot, read-back verification and rollback.

## Fixture and tests

`docs/fixtures/home-network-profile-v0.1.json` is synthetic. The Rust module's unit tests include positive validation and negative controls for guest/lab lateral access, IoT-to-management access, WAN-originated traffic, DNS/DoT bypass ports, unauthorized upstream DNS, IPv6 coverage, overlapping IPv4/IPv6 prefixes, duplicate VLANs, default-allow, payload capture, reasoning authority, router UPnP/WPS/WAN-admin, WPA3/PMF mismatch, ICMPv6 under disabled IPv6, and overlapping port ranges.

The current environment does not have `cargo`, `rustc`, `rustfmt` or `nix`; this change must be compiled and tested by repository CI before merge. No NixOS configuration or physical network has been changed.

## Next implementation gates

1. Add typed control-plane services for DHCP, RA, DHCPv6, neighbor discovery, ICMPv6 path MTU and multicast behavior.
2. Add target observation for router model/firmware/EOL, switch VLAN table, AP SSID/security/PMF, router firewall state, IPv6 state and UPnP/WPS.
3. Add renderers for one explicitly supported backend at a time; start with NixOS `nftables` and a disposable network namespace/VM, not direct router mutation.
4. Add a deterministic renderer oracle and runtime negative controls for every forbidden zone pair, both IPv4 and IPv6.
5. Bind apply/rollback to the existing Nixward ChangePlan/ChangeAuthorization machinery; never add a second approval system.
6. Only then add router-vendor adapters and physical-site qualification.
