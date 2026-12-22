# ZeroGuard network simulation workspace

This browser-only, synthetic education workspace supplements the guided OT/IT Architecture Studio. It is not a packet generator, network scanner, Cisco Packet Tracer equivalent, or virtual appliance emulator.

## Two deliberately distinct fidelity modes

- **Abstract (project version 1):** Existing training projects and local storage remain readable. The graph selects a deterministic VLAN-compatible forward path, evaluates role-family controls, and reports delivery without promising a return path or IP forwarding.
- **Routed IPv4 (project version 2):** Choose Routed example · OT or IT (examples include a local subnet, firewall, DMZ, and downstream management router), or New IPv4 topology. Configure an IPv4 address and /1–30 prefix on each addressable data cable end. Configure endpoint default gateways and static routes with an explicit next-hop IP, prefix (/0–32) and outbound interface. Connected routes derive from interface addresses. IP forwarding is entirely synthetic.

Routed examples include independently evaluated request and reply routes. To practice diagnosis, disconnect a link, turn a node off, set an off-link endpoint gateway, delete a static route, or add an intentionally invalid next hop. The trace reports which stage failed. Restore configuration to rerun recorded acceptance tests. The optional one-way setting deliberately claims no reply verification.

## Demonstrated capabilities

- Editable topology: 100 devices and 200 links; seven zones, editable cable VLANs and media labels; versioned checked JSON project import/export (up to 5 MiB) and local persistence. Routed mode hides the legacy device-level VLAN field to avoid implying it controls the routed interface.
- Deterministic same-subnet delivery, endpoint gateway choice, per-interface connected and static-route selection by longest matching prefix, connected preference only for ties, exact VLAN-constrained neighbor resolution, no implicit endpoint/router L2 bridging, duplicate-neighbor detection, forwarding loop detection and 64-hop limit.
- Explicit endpoint interface selection when multihomed; separate forward and reply link paths, route choices, and failure reason. A reply through an unexpected gateway/interface pair fails the synthetic session-state gate. Successful asymmetric routed paths are identified rather than assumed symmetric.
- Ordered gateway and firewall/NGFW policy with default deny; an unprotected cross-zone "design" outcome is a design warning, not an on-wire security denial. Rules use simulated endpoint zones and selected service labels, not vendor-specific interface-zone or address-object semantics. The design gate is a cross-endpoint-zone check only and is not exhaustive conduit assessment.
- Abstract inline IPS/WAF/proxy, synthetic approval on VPN/ZTNA/NAC/PAM/PKI, one-way diode direction and DLP marker handling; these share role-family behavior, not actual product functions.
- Passive observation, fictional endpoint containment outside OT, OT human review instead of automatic isolation, synthetic event telemetry to consoles. Markers are fictional test flags, not real attacks or payloads.
- Power/link outages, test assertions, exact trace links, and export of scoped acceptance evidence; results never establish regulatory compliance.

Tests: `node --test tests/sim_workspace.test.cjs tests/sim_ipv4.test.cjs tests/network_lab.test.cjs` (install JS DOM harness `npm install --no-save --no-package-lock jsdom@26` before running). Python and full app checks remain in CI.

## Fidelity boundaries

The model chooses a deterministic shortest VLAN path to an explicitly selected IP neighbor. It does not simulate real ARP frames, CAM learning, STP, tagged trunks, LAG, dynamic routing, route recursion, ECMP, IPv6, IPv4 link-local addressing (169.254/16), NAT, /31 or /32 interface schemes, packet timing, bit-level media, TCP handshakes/sequence tracking, encryption or protocol payload exchanges. Static forwarding selects the configured longest-prefix route and diagnoses unavailable next hops without automatically choosing less-specific alternatives. A cable-down event does not dynamically withdraw a connected/static route or trigger routing failover. Actual routers have additional route-admission and control-plane behavior. The stateful policy exercise is a **single synthetic request/reply pair**, not a persistent connection table. A routed one-way flow reports only forward success. The selected path is not all possible network paths.

Every piece of equipment is an abstract role. DNS, DHCP, NTP, directory, backup, xIoT, cloud and AI are generic endpoints or service labels; CMC, SIEM, XDR, FortiManager-like and other consoles are not branded vendor software. Physical media are labels, not vendor port compatibility. The existing guided labs remain the place for maintenance and standards workflows. No code emits packets or connects to real devices. Do not enter operational configurations; use fictional lab data. Real deployment requires approved site-specific maintenance and validation.

## Design reference and further engineering gates

- [RFC 1122 §3.3.1](https://www.rfc-editor.org/rfc/rfc1122#section-3.3.1) informs local versus remote host delivery and gateway selection.
- [RFC 3927 §2.7](https://www.rfc-editor.org/rfc/rfc3927#section-2.7) motivates excluding IPv4 link-local addressing, which is not routable.
- [RFC 1812 §5.2.4](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.4) informs IP next-hop and longest-match forwarding; this is only a subset.
- [NIST SP 800-41 Rev. 1](https://csrc.nist.gov/pubs/sp/800/41/r1/final) informs gateway policy and stateful inspection concepts.
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) informs OT availability and segmentation; [NIST CSF](https://www.nist.gov/cyberframework) frames security outcomes.
- [Cisco Packet Tracer](https://www.netacad.com/courses/packet-tracer) illustrates actual protocol simulation, distinct from the model here.

Remaining engineering gates: explicit per-port VLAN configuration and Ethernet learning; routing control-plane and protocol state machines; service-level packet lifecycle; independently validated device behavior; standards-backed acceptance mappings; isolated emulation adapters only with legal images and suitable compute. GitHub Pages alone cannot run appliance VMs.
