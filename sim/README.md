# ZeroGuard expandable network workspace

This workspace supplements the guided OT/IT Architecture Studio, rather than replacing it.
It is an offline-in-browser, synthetic forward-flow educational model. It is not a
Cisco Packet Tracer equivalent or a virtual appliance emulator.

## Demonstrated capabilities

- Editable topology: 100 devices and 200 links, seven zones, labeled media and VLANs.
- Endpoint, switch, routing, firewall/NGFW and explicit first-match zone policy;
  default deny at security gateways. The separate "design" outcome indicates a
  cross-zone path without a gateway, not a real on-wire denial.
- Abstract inline IPS/WAF/proxy, synthetic approval on VPN/ZTNA/NAC/PAM/PKI,
  one-way data transfer direction and DLP marker handling; these share role-family
  behaviors, not actual product functions.
- Passive observation, local fictional endpoint containment outside OT, OT human
  review instead of automated containment, and explicit telemetry to management
  consoles. No synthetic alert simulates a genuine intrusion.
- Power/link failures, local project persistence, checked JSON import, export,
  ordered policies, trace and acceptance evidence. Exported evidence is scoped to
  the topology and selected cases, never a statement of compliance.
- Role-specific regression checks; browser DOM checks for the build/flow/export
  workflow. See `tests/sim_workspace.test.cjs`.

## Fidelity boundaries

The graph is deterministic and chooses a candidate based on available links and VLAN
continuity before evaluating downstream policy. It does not calculate IP routes or
simulate frames, ARP, STP, routing protocols, TCP session/reply states, timers,
throughput, encrypted sessions, payload inspection, real device images or license
features. The selected path is not a representation of ECMP or all possible paths.
xIoT, cloud and AI roles are generic endpoints. DNS, DHCP, NTP, directory and backup
roles are endpoint placeholders; service names are flow labels. CMC, SIEM, XDR,
FortiManager-like and other console roles do not implement real vendor software.
Physical cable media are labels, not vendor port-capability validation. Use the
existing guided labs for port, maintenance and standards workflows. No code sends
packets or connects to real target devices.

## Design references and validation gate

- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
  for OT availability and segmentation concepts.
- [NIST CSF](https://www.nist.gov/cyberframework) for security outcome framing.
- [Cisco Packet Tracer](https://www.netacad.com/courses/packet-tracer) for
  distinguishing actual protocol simulation from graph-based classroom exercises.

Next development gates: standards-backed evidence matrix with actual functional
test mappings; per-interface IP and mask validation; explicit L2/L3 forwarding,
stateful return flows, reproducible packet lifecycle and isolated emulation adapters
only with legal images and a suitable compute environment. GitHub Pages alone
cannot run appliance VMs. Deployment readiness always requires approved
site-specific testing, maintenance and rollback on a representative platform.
