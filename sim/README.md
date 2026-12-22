# ZeroGuard network simulation workspace

This browser-only, synthetic education workspace supplements the guided OT/IT Architecture Studio. It is not a packet generator, network scanner, Cisco Packet Tracer equivalent, or virtual appliance emulator.

## Ethernet lab release · project version 3

[Open the simulation workspace](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/) and select **Start Ethernet lab**. Export the current draft first if you want to keep it. Nothing in the lab needs a real IP address, operational configuration, device credentials or an appliance image.

### Commission the fictional site

1. Run **Trace** for Operator HMI → Line PLC. In **Packet events** select **Frames** and step through the broadcast request, unicast reply and ICMP exchange. The topology highlights the corresponding device and cable. The VLAN 10 tag is visible on the trunk only.
2. Trace again to see cache hits. Advance 300 simulated seconds and trace once more. The switch floods the now-unknown destination only within VLAN 10 while the ARP mapping is still usable. Advance another 600 seconds to expire both tables. A trace advances time by one second. These timers are lab choices.
3. **Run saved tests** starts eight independent cold cases. Inspect the HMI → historian HTTPS connection and the visitor → IT server SSH refusal. Use **TCP listeners** to open SSH on the IT server and rerun. The refusal test should fail. Restore the closed listener.
4. Load **Repair a trunk**. Two cases should fail. Trace HMI → PLC, inspect the ingress decision on the east uplink and compare the IT path. Restore the missing VLAN on that end without removing the working one. The target is **8/8**. The deliberate overlap of private addresses across the two VLANs makes isolation observable without a router.
5. In **Ethernet ports** change the allowed source MAC at the west HMI access port to a different fictional unicast MAC. The first frame is dropped before source learning. The firewall marker test also fails because it requires prevention at the firewall. Restore the HMI address from the port table.
6. Use **Projects, evidence & abstract labs** to export the topology and evaluated suite separately. Runtime tables and the interactive clock never enter a project. A reload starts cold. Evidence includes the test configuration, per-case outcomes and packet events. Only the first 1,600 packet events per trace are retained. The omitted count is explicit. A required event absent from retained evidence cannot pass.

### What Ethernet v3 models

- Each data cable has two explicit ends. An IP interface sends and accepts untagged Ethernet. A bridge access port assigns one local VLAN. A switch-to-switch trunk has an explicit nonempty allowed list at each end and an optional common native VLAN. Native frames cross untagged. Other admitted frames carry a synthetic 802.1Q tag. The lab guards against mismatched port modes, access VLANs or native VLANs across a bridge link. Physical switches can instead forward into the wrong VLAN.
- Switches and modeled access points learn source MACs per VLAN, filter same-port destinations, flood broadcasts and unknown unicasts without reflecting them to ingress, and forward learned destinations on one port. A repeated bridge/VLAN during traversal ends the exercise with a loop error and clears dynamic state. This is a bounded safety check, not STP. Transparent appliance roles relay on matching access VLANs. Static single-source MAC restriction is optional on switch access ports.
- Locally administered MACs are assigned deterministically by device and cable ID. Each IP hop resolves its own next hop with a local ARP request and reply. Entries are scoped to an interface. Duplicate owners fail resolution. A one-way diode may prevent the ARP reply even for a one-way IP test. A missing neighbor fails after one attempt. No proxy ARP, retries, gratuitous ARP or negative caching.
- ICMP echo carries type, code, identifier and sequence. Routers decrement the configured initial IPv4 TTL on each leg. Expiry stops forwarding and records the router without generating a separate time-exceeded packet. ACK and reply paths are routed independently. A reply that skips a forward policy gateway fails the inspection design check.
- TCP setup uses synthetic sequence and acknowledgment values for HTTPS, SSH, RDP, Modbus TCP, OPC UA and MQTT. Listeners are open by default except when the project closes them. A refused connection requires the returning reset to reach the client. A one-way TCP test verifies only the SYN. No persistent TCP connection, retransmission, payload, TLS, teardown or server software is emulated. Other service names remain labels.
- Saved Ethernet tests may require an event at a named device and optionally on a specific cable in addition to the overall result. A blocked path alone need not prove a particular security control worked. A topology change clears prior results, including export eligibility. The optional event matches any retained leg of the case.

### Compatibility

**New Ethernet topology** starts empty. **Upgrade IPv4 to Ethernet** converts a v2 draft into v3 upon confirmation. Export v2 first to retain the original draft. The converter preserves addressing, routes, rules and case definitions and initializes bridge access ports from the previous cable VLANs. Rerun tests after upgrading because the forwarding model changes. Existing v1 and v2 imports continue using their original modes.

## Earlier project modes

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

Run `node --test tests/sim_workspace.test.cjs tests/sim_ipv4.test.cjs tests/network_lab.test.cjs` (install JS DOM harness `npm install --no-save --no-package-lock jsdom@26` before running). Python and full app checks remain in CI.

## Fidelity boundaries

Version 2 chooses a shortest VLAN path without MAC, ARP, tagged trunks or TCP state machines. Version 3 uses the Ethernet and handshake models above. No version simulates physical packets, STP, LAG, dynamic routing, route recursion, ECMP, IPv6, IPv4 link-local addressing (169.254/16), NAT, /31 or /32 interface schemes, packet timing, bit-level media, encryption or application payloads. Static forwarding selects the configured longest-prefix route and diagnoses unavailable next hops without automatically choosing less-specific alternatives. A cable-down event does not dynamically withdraw a connected/static route or trigger routing failover. Actual routers have additional route-admission and control-plane behavior. Policy state lives for one synthetic trace, including the final ACK for a successful v3 TCP exercise. A routed one-way flow reports only forward success. The selected path is not all possible network paths.

Every piece of equipment is an abstract role. DNS, DHCP, NTP, directory, backup, xIoT, cloud and AI are generic endpoints or service labels; CMC, SIEM, XDR, FortiManager-like and other consoles are not branded vendor software. Physical media are labels, not vendor port compatibility. The existing guided labs remain the place for maintenance and standards workflows. No code emits packets or connects to real devices. Do not enter operational configurations; use fictional lab data. Real deployment requires approved site-specific maintenance and validation.

## Engineering references

- [IEEE 802.1Q](https://1.ieee802.org/maintenance/p802-1q-rev/) describes the scope of VLAN-aware bridges. [Cisco VLAN trunks](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-12/configuration_guide/vlan/b_1612_vlan_9300_cg/configuring_vlan_trunks.pdf) illustrates native VLAN and allowed-list behavior.
- [Cisco MAC learning and aging](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/cdp-lldp-mac-udld/cdp-lldp-mac-udld-configuration-guide.pdf) and [port security](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3850/software/release/37e/consolidated_guide/b_37e_consolidated_3850_cg/configuring_port_based_traffic_control.pdf) inform the switching exercises. These are selected behaviors, without vendor interoperability claims.
- [RFC 826](https://www.rfc-editor.org/info/rfc826/) and [RFC 1122 §2.3.2](https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2) inform ARP resolution and cache handling. [RFC 792](https://www.rfc-editor.org/rfc/rfc792) informs ICMP echo. [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html) informs basic TCP establishment and reset behavior.

- [RFC 1122 §3.3.1](https://www.rfc-editor.org/rfc/rfc1122#section-3.3.1) informs local versus remote host delivery and gateway selection.
- [RFC 3927 §2.7](https://www.rfc-editor.org/rfc/rfc3927#section-2.7) motivates excluding IPv4 link-local addressing, which is not routable.
- [RFC 1812 §5.2.4](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.4) informs IP next-hop and longest-match forwarding; this is only a subset.
- [NIST SP 800-41 Rev. 1](https://csrc.nist.gov/pubs/sp/800/41/r1/final) informs gateway policy and stateful inspection concepts.
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) informs OT availability and segmentation; [NIST CSF](https://www.nist.gov/cyberframework) frames security outcomes.
- [Cisco Packet Tracer](https://www.netacad.com/courses/packet-tracer) illustrates actual protocol simulation, distinct from the model here.

Remaining engineering work includes spanning tree, routing protocols, service-level protocol exchanges, independent device validation, standards-backed acceptance mappings and isolated emulation adapters with licensed images and appropriate compute. GitHub Pages alone cannot run appliance VMs.
