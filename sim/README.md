# ZeroGuard network simulation workspace

This browser-only, synthetic education workspace supplements the guided OT/IT Architecture Studio. It is not a packet generator, network scanner, Cisco Packet Tracer equivalent, or virtual appliance emulator.

## Directional port monitoring · Ethernet and resilience projects

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/) and export your draft before selecting **Troubleshoot port mirroring**. An HMI reads a historian over HTTPS. The firewall denies SSH. Both firewall decisions are correct, but the monitor misses the HTTPS reply.

1. Start at 1/2 under **Architecture coverage**. Inspect the HTTPS exchange. The HMI-facing port on west receives the SYN and ACK and transmits the SYN-ACK. Receive-only capture therefore sees two of the three legs. The denied SSH request requires only one forward observation.
2. Under **Monitor a cable and direction**, keep the operator cable. Try **Transmit only**, apply and rerun. Inspect the lone copied reply. Select **Both directions**, apply and rerun for 2/2. Each copy references its original frame number in the packet timeline.
3. Change to another port or whole-device monitoring. Rerun to see why evidence from another observation point cannot satisfy a pinned requirement. Restore the operator cable and both directions before exporting the project and evidence.

**Custom designs.** Connect an observation attachment from a forwarding device or endpoint to a passive IDS, NDR or TAP. Apply a source cable and direction before adding a monitored requirement to pin that cable. Existing requirements without a pin use the active attachment settings. Removing a monitored cable leaves capture disabled until reconfigured. Reusing an ID rebinds it. Whole-device mode remains available for legacy designs.

**Boundaries.** Receive and transmit are relative to the mirror source. A copy represents a synthetic IPv4 transmission at the cable, before receiver filtering. This includes flooded frames. Coverage counts only copies of frames on the selected path, with the correct sensor, attachment and leg. ARP, bandwidth contention, capture truncation, remote transport, vendor-specific hardware behavior and payload inspection are outside this model. Marker alerts require a copied forward frame on configured ports. Visibility alone proves neither detection nor log receipt.

[Cisco's SPAN guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/span.html) describes receive, transmit and bidirectional capture. This exercise uses those concepts without vendor emulation. Run `node --test tests/sim_mirror.cjs` and `python3 tests/verify_mirror.py` for focused tests and 432 combinations of sensor power, mirror status, source port, direction and primary-path availability.

## Restrict OT access · editable endpoint policy

[Open the workspace](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/) and export your draft before selecting **Restrict OT access**. The operator HMI and the line PLC share a zone. Only the HMI should reach the historian over HTTPS.

1. In **Architecture coverage**, inspect both failures. The HMI connects through a broad permit and the PLC also connects. Both exchanges are synthetic.
2. Follow **Review policy order**. Rule 1 covers every match of rule 2. Move the HMI-specific rule up and rerun coverage. The HMI now uses the intended rule, but the PLC still matches the remaining broad permit.
3. Delete the zone-wide permit and rerun. Expect 2/2. Inspect the HMI handshake, the mirror evidence and the PLC denial. Export the project and evidence for replay.

**Editable scope.** Ethernet and resilience projects (v3/v4) now accept source and destination device IDs alongside zone, service and action. IDs are simulated endpoint identities. A device-specific rule still requires its zone conditions to match. Removing an endpoint removes rules referencing it. Review remaining permits after removal. Existing v1/v2 models retain zone rules and v5–7 keep their scenario behavior.

**Exact checks.** Enable the explicit-rule checkbox when adding a requirement to demand both IDs, both exact zones, service and action in the first matching rule at the selected gateway. Default deny satisfies an ordinary deny probe but fails an exact deny check. Other policy devices on that path need separate requirements. Pair positive probes with unwanted peer flows. A passing sample cannot prove global isolation.

**Review limits.** The warning identifies full containment by a single earlier rule. It does not combine multiple rules or prove reachability. Rule fields outside the supported schema are rejected in v3/v4 to prevent misspelled selectors silently widening a permit. Projects without exact checks keep their existing evaluation.

Run `node --test tests/sim_policy.cjs` and `python3 tests/verify_policy.py` for the focused regressions and independent decision table. With Python Playwright and Chromium installed, run `python3 tests/browser_policy.py` from the repository root. Set `CHROMIUM` to select a browser binary. Add `--live` to compare published resources with the checkout before exercising them.

## Firewall change rehearsal · editable Ethernet and resilience projects

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/) and export your draft before choosing **OT firewall change**. This loads an editable six-device plant design. For your own v3/v4 topology, use **Architecture coverage → Rehearse firewall change**. Rehearsals run on a private copy of the current project. Export the change report before closing, resetting or reloading.

**Commissioning exercise.** Planning needs HTTPS to a historian in the DMZ. The IT firewall must deny SSH and the IT monitor must see the expected traffic. The plant firewall must continue to pass the local controller's OPC UA exchange and deny its SSH probe throughout IT maintenance.

1. Select **border** and take a checkpoint. Review all four baseline rows. The separate **plant** firewall lacks its own monitored allow. To rehearse on plant, add a mirror and a monitored allow requirement for it.
2. Disable **transit**. The HTTPS path fails. SSH is still denied upstream and the two plant flows continue, giving 3/4. Compare the packet events with the baseline. In a separate session, power off border or disable **office** to see both IT checks fail and both plant checks survive.
3. Restore service and verify against the baseline. Acknowledge the simulated window, stage Lab-2 and restart. Try **Boot without rules** to simulate a failed policy migration. The firewall comes online, but the permitted HTTPS flow now encounters default deny. Verify the failure and restore the checkpoint. Run verification again to prove rollback.
4. Reset, take a new checkpoint, then approve, stage, restart, boot normally and verify. Repeat with a fresh approval for Lab-3. Inspect the previous outage and download the report. Rollback always returns to the original Lab-1 checkpoint, including after the second hop.

| Scope | Evidence and limits |
| --- | --- |
| Preflight | An online firewall or NGFW needs both a monitored allow and a forward denial naming that device. Every saved architecture requirement must pass. Ordinary saved tests and unrelated guided exercises are outside this score. |
| Change model | One optional power or interface outage per rehearsal. Interface failure takes down one configured data cable at both ends. Results use cold steady-state forwarding. No reboot timing, redundancy protocol, real firmware image, CVE mapping or vendor compatibility is modeled. |
| Update and recovery | Fictional revisions advance one hop per approval. Boot failure leaves the device offline. Policy migration failure clears the selected device's rules on the isolated copy. Verification checks the configuration and recomputed evidence against the checkpoint. A healthy boot alone cannot accept an update. Verified rollback is a separate outcome. |
| Report | JSON contains the original topology, operation sequence, committed and candidate revisions, online state, selected fault link, and per-flow results at each measured stage. Packet inspection reruns the chosen snapshot. Approval and staging alone have no flow result. Reports are local training records without authentication or project import semantics. |

Run `node --test tests/sim_maintenance.cjs` for prerequisite, isolation and transition regressions. Run `python3 tests/verify_maintenance.py` for the independent expected histories across 80 combinations of outage, hop count, boot outcome and rollback.

## Architecture coverage for user-built designs

[Open the workspace](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/). Export your draft before switching scenarios. Choose **New resilient topology** or **New Ethernet topology** to wire your own design. Configure endpoint addresses, gateways, routes and zone policy. For passive visibility, add a mirror from an on-path device to an IDS, NDR or TAP role. Use the **Architecture coverage** link in the scenario toolbar.

For a quick walkthrough, choose **Start resilience lab**. Under **Trace a flow** choose hmi → history on HTTPS. In **Architecture coverage** choose Allow and return at edge, with west as mirror source and sensor as destination. Add the requirement, then repeat with SSH and Deny forward. **Run coverage** should show 2/2. Disconnect span and rerun. The gateway checks still pass, but both visibility checks fail. Reconnect and inspect the exchange. Numbers refer to the packet event list for that cold run.

| Capability | Freely editable scope | Evidence and limits |
| --- | --- | --- |
| Requirements | Projects 3 and 4 support up to 32 saved requirements. Select endpoint IDs, optional interfaces, TCP service or ICMP, allow/deny and intended policy gateway. Add separate rows for additional gates or sensors. | Each row pins source and destination zones. Device or cable removal leaves the requirement available for diagnosis. IDs identify roles in a design. Reusing an ID rebinds it. |
| Allow | Routing, link and port configuration, ordered zone rules and modeled TCP listeners | Requires delivery, reply and TCP final ACK where applicable. Each required leg needs ingress and matching state or permission at the named gateway. Wildcard permits trigger review. Passing a sampled service does not establish least privilege. |
| Deny | Default or explicit forward denial at a named policy device | A different blocker, missing route, lost reply or closed listener cannot earn credit. Downstream availability requires its own positive test. |
| Optional visibility | Whole-device or single-port directional observation attachment to a powered passive sensor | Port mode requires a recorded copy on each required leg. Legacy mode uses selected-path presence. No alert delivery, retention or inspection credit. |
| Portable evidence | **Export project + evidence** then **Projects, evidence & abstract labs → Import project** | The bundle contains the validated project, requirements, outcomes, paths, packet addresses, matched policies and event references. Import reruns locally and flags different summaries. It cannot authenticate the file or detect edits that leave the summary unchanged. A normal project export includes requirements without verdicts. |
| Scenario-only behavior | Service commissioning in v5, dedicated assurance in v6, boundary NAT and tunnel drills in v7, standalone dual stack | These exercises have their own configuration and evidence. They do not add general services, IPv6, NAT or a SIEM to user-built v3/v4 coverage. |

Each row uses a new steady-state session with TTL 64, replies enabled, no synthetic marker and no authorization flag. Only the endpoint, interface and service selectors are shared with the flow form. Existing saved acceptance tests stay separate. A blank list has no score. Verify positive and negative probes for every boundary you intend to cover.

Run `node --test tests/sim_design.cjs` and `python3 tests/verify_design.py`. The four-zone fixture in `tests/design_topology.cjs` is built from a blank workspace. A separate Python decision table checks 1,024 combinations of forwarding, denial attribution, mirror visibility and return state.

## Dual-stack commissioning · standalone exercise

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/), select **Commission dual stack** and inspect the first failed exchange. This fixed circuit runs separately from projects 1–7. Closing it preserves the project draft. Reloading discards the exercise settings. Export evidence to keep the applied values and traces. The evidence file is a report and cannot be imported as a project.

**Goal.** Analyst → Gate firewall → Core router → Portal. Both families must complete TCP handshakes on 443 and meet a forward denial at Gate on 22. IPv6 must also acquire an address and default router. A lost SSH reply never earns policy credit. Each check starts cold. A probe can correctly show a denial with transit down while the overall exercise fails on HTTPS.

1. Start at 3/5. IPv4 works. In the IPv6 HTTPS trace, locate the delivered SYN and compare the SYN-ACK destination with Core's return prefix.
2. Set Core's return route to `2001:db8:10::/64`. Run again. At 4/5, inspect IPv6 SSH to see which policy admitted the exchange. Set Gate IPv6 policy to **HTTPS only** for 5/5.
3. Try a zero router lifetime. The address survives, but there is no default route. Compare that with an invalid RA hop limit, disabled autonomous flag and a duplicate candidate. Next, silence the transit neighbor in just one direction, lower the initial hop limit to 2, or remove the IPv4 return route. Restore each change before the next trial.

| Component | What the evidence demonstrates | Model boundary |
| --- | --- | --- |
| IPv4 | Existing routed Ethernet engine, ARP, Gate zone policy, Core return route and TCP state | Fixed 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 segments |
| IPv6 configuration | Hexadecimal parsing, canonical display, bitwise prefix matching, link-local RA, autonomous /64, fixed host ID, simulated DAD conflict and default router selection | Documentation space only. No embedded IPv4 syntax, privacy addresses, DHCPv6, lifetime countdown or full RA option processing |
| IPv6 forwarding | Interface-scoped NS/NA, cache hits, one static route each way, connected delivery, hop decrement at both routers and per-exchange state | Distinct teaching model on the same fixed circuit. Gate uses fe80::1 on LAN and transit. Core uses fe80::2 on transit and fe80::1 on DMZ. Link-local setup is assumed. No wire frames, NUD timers, extension headers, fragmentation or dynamic IPv6 routing |
| Family policy | Separate HTTPS and SSH exchanges per stack, independent allow modes and shared transit outage | Two sampled ports with a single analyst and server. No TLS negotiation, SSH session, arbitrary ACL language or universal isolation claim |

Primary references cover [IPv6 addressing](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.2), [canonical form](https://www.rfc-editor.org/rfc/rfc5952.html#section-4), [documentation space](https://www.rfc-editor.org/rfc/rfc3849.html), [neighbor and router discovery](https://www.rfc-editor.org/rfc/rfc4861.html#section-6.1.2), [SLAAC and DAD](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.5.3) and [hop limits](https://www.rfc-editor.org/rfc/rfc8200.html#section-3).

Run `node --test tests/sim_dual.cjs` and `python3 tests/verify_dual.py` from the repository root. The latter compares 1,290 values with Python's ipaddress library and checks 2,160 combinations against independently derived outcomes.

## Site edge commissioning · project version 7

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/), export any existing draft, then choose **Commission site edge**. The fictional analyst needs HTTPS access to a plant DMZ historian even during a primary circuit outage. Two enterprise clients must simultaneously reach a public partner. The partner may access only the published HTTPS portal. Keep the OT cell isolated.

1. Start at 12/14. Compare the two clients' edge decisions and the PAT bindings. Inspect **Primary cut** and compare the request with its reply. Inspect the denied flows in each stage.
2. Open **Edge settings**. Allocate at least two ports and correct the standby peer to **Up**. Apply the changes and check for 14/14. Select **Export run** to keep the evidence. The seven saved network probes each start cold and cannot prove shared capacity or resilience.
3. Inject one fault at a time. Disable reverse state to break the return translation. Remove the enterprise historian route to exercise the protected destination guard. Remove the plant return route to see forward success and reply failure. Change the selector, public alias or policy and identify where the trace first diverges. Restore the project between trials.

| Area | Implemented evidence | Boundaries and omissions |
| --- | --- | --- |
| Dual-stack exercise | Independent IPv4 and IPv6 policy, SLAAC, neighbor and return path checks | Fixed circuit above, separate from project files |
| Projects 1–6 | Graph, IPv4, VLAN and ARP, resilience, services, and assurance exercises remain importable | Separate versions retain their own semantics. Opening v7 does not combine DHCP, TLS or sensor assessment with NAT. |
| Static publication | Partner targets 198.51.100.9 via an ISP host route. Enterprise translates the destination before policy and restores the alias on replies. SSH must reach the enterprise denial. | One routed alias and one DMZ server. No proxy ARP, hairpin or dynamic address pool. |
| Outbound PAT | Two clients share 198.51.100.1. Lowest free TCP port, per-peer tuple checks, rejection of new inbound SYNs, exhaustion, and opening/established reservations for 240/7440 virtual seconds | Fixed partner, fresh client port per probe. No UDP NAT, FIN lifecycle, live sockets or interoperable TCP implementation. Configuration changes start fresh state. |
| Private routing | Five cold trials cover primary, primary transport cut, dual cut, restoration and primary tunnel disabled. Handshake and two synthetic messages must travel as outer envelopes in both directions on successful paths. | Floating next hop tracks physical availability only. A peer mismatch fails closed. No IKE, keys, encryption, timer convergence, session migration or real VPN. The WAN check covers modeled IPv4 frames on the named links. |
| Policy | Each stage checks the peer, direct OT and lateral denials at the designated firewall. A separate inventory check rejects extra permits, unexpected data links and missing cell attachment. | Fixed named reference topology and sampled flows. The attachment check inspects configuration and link status. No claim of universal isolation or certification. |
| Remaining fidelity gaps | Offline, deterministic, exportable teaching evidence | No vendor CLI or firmware, real RF, general IPv6 topology editing, BGP, full protocol stacks, wire capture, or Packet Tracer project compatibility. |

Run `node --test tests/sim_ipv4.test.cjs` and `python3 tests/verify_edge.py`. The latter derives expected policy, routing, path and frame outcomes independently for 1,728 combinations.

Design references include [traditional NAT and NAPT](https://www.rfc-editor.org/rfc/rfc3022), [TCP NAT timers, §5](https://www.rfc-editor.org/rfc/rfc5382#section-5), [documentation addresses](https://www.rfc-editor.org/rfc/rfc5737), [IPv4 forwarding](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.4.3), [DISCARD and PROTECT policy concepts](https://www.rfc-editor.org/rfc/rfc4301#section-4.4.1), [NIST VPN guidance](https://doi.org/10.6028/NIST.SP.800-77r1) and [NIST OT security guidance](https://doi.org/10.6028/NIST.SP.800-82r3). The exercise borrows selected concepts only.

## Architecture assurance · project version 6

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/) and export any draft you need to keep. Select **Audit IT controls** or **Audit OT controls**. Each exercise starts with 6/9 checks passing. Its four network tests can all pass while monitoring is incomplete.

### Student workflow

1. Start with the first failed check. Use **Inspect events** and the security filter to locate the packet, observer or enforcement decision. On an authorized exchange, look for a scoped allow, a reply and a complete transaction. On the marker exchange, identify the actual stopping point.
2. Compare **Collector records** with the local trace. Look for missing generation, a missing manager receipt, a filtered record or an unapproved route. Select a forwarded event to inspect its synthetic UDP/514 path.
3. Change **Control settings**, apply the changes, and repeat the audit. The topology editor controls power, physical and logical attachments, inline device mode, addressing and rule order. Edits invalidate earlier evidence. **Export audit** saves the topology, outcomes, traces, table snapshots, reporting health, records, incident and objective links. Use **Export project** for a reloadable draft. Imports recompute evidence on the next audit.
4. Explain any remaining gap using **Objective evidence**. A successful exercise needs 9/9, six stored records under the scoped policy and one matching incident. Independently review the operational evidence listed on each card.

<details>
<summary>Instructor notes, expected repairs and counterexamples</summary>

- IT has the correct IDS but copies the other workstation's port. Select the access switch's `inside` cable and both SPAN directions. Try transmit only. A forward alert can reach the collector while return visibility still fails.
- OT uses a passive TAP. The operator station has a failed content update and the collector drops the IPS record. Restore collection of all sources and use **Update agent** with manager reporting and distribution available. The HMI reports a review event. This exercise never isolates OT automatically.
- Set the zone firewall to prevent the harmless marker before the named IPS. The application still works. The IPS check must fail. Restore the firewall's marker mode to observe. Ordered policy still applies in both modes.
- Power off the collector or disconnect `agentFeed`. Compare a successful packet transaction with missing storage or missing manager receipt. Stop the collector process to demonstrate a delivered datagram without a stored record.
- Change the IDS clock by 45 seconds or give it a mismatched flow ID. All six records can be stored while correlation fails. Replace an endpoint-specific permit with a broad allow to distinguish delivery from authorization scope.

</details>

### What the audit proves

| Check | Evidence required in this run |
| --- | --- |
| Authorized transaction | The specified client reaches the portal or historian on HTTPS with an exact endpoint, zone and service permit at `edge`. The inline IPS appears on both paths. TCP setup and two synthetic data legs succeed. |
| Reject other client and reject SSH | Separate probes from a peer on HTTPS and the designated client on SSH must meet forward denials at `edge`. A reset, missing route or denial by a different device cannot satisfy these checks. |
| Inline prevention | A harmless training marker reaches the named IPS after firewall permission. The inbound frame, matching block and egress drop must agree. The server must receive no marker frame. |
| Passive visibility | Actual simulated IPv4 frame copies on the selected cable demonstrate both directions of the normal exchange and an IDS alert on the marker. SPAN receive and transmit are relative to the attached switch port. The TAP model copies both directions on the attached cable. |
| Endpoint and manager | A running agent with one active attachment to the intended host, enrollment, a heartbeat at most five minutes old, current content and an alert or OT review event. An IT containment action is visible and cannot substitute for an IPS block. |
| IPS update health | A current revision and an available management attachment. A failed update leaves the earlier training rule active. Distribution and a working management relationship are required to confirm a retry. |
| Central collection | One heartbeat, two firewall denials and three marker events must reach the manager and be stored at the designated SIEM under the scoped management policy. Each datagram uses the packet engine. Successful storage through a broad rule remains visible and fails the policy check. |
| Correlation | The agent, passive IDS and inline IPS each contribute a stored observation of the same marker flow, using their own frame references and the IP addresses, ports and transport. The earliest and latest source times must be within 30 seconds inclusive. |

**Scope.** Version 6 is a bounded assessment of named roles in two editable reference topologies. Expected IDs are fixed so moving a control or removing a test cannot redefine the assignment. Start with the v6 templates. Versions 1–5 keep their separate project models and exercises. The v6 client uses static IPv4. Use v5 to exercise DHCP, certificate decisions and other commissioning dependencies.

The marker is metadata on a synthetic flow. No attack content, inspection of real traffic, payload recognition or decryption is modeled. Sensor observation and endpoint association use mirror attachments. Source-to-manager attachments represent logical reporting and update availability. They do not emulate a vendor management protocol. The second reporting hop traces a separate synthetic UDP datagram for each record. Service health, event timestamps, revisions, filtering and sensor skew are controlled inputs. Heartbeat times precede the run by the selected age. Each audit starts cold, has no production ingestion and retains no live incident history. Correlation covers one incident per run. Queue pressure, SPAN overload, signature quality, real updates, durable retention and response workflows require additional testing.

### Public sources and interpretation

The objective cards are a teaching crosswalk. Their **Modeled** and **Gap** labels apply only to the specified exercise evidence. They make no determination of legal applicability, conformity, certification or security level. No score is transferred into the broader standards register.

- [NIST CSF 2.0, Appendix A](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=26) informs network monitoring (DE.CM-01), endpoint monitoring (DE.CM-09) and multisource analysis (DE.AE-03). Confirm operational baselines, inventory, monitoring coverage and analyst handling separately.
- [NIST SP 800-82 Rev. 3, PDF p. 92](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf#page=92) informs passive boundary monitoring, host compatibility and caution about automated responses in OT. Production placement and response actions require safety engineering.
- [Saudi NCA ECC 2:2024, PDF pp. 25 and 29](https://cdn.nca.gov.sa/api/files/public/upload/86e09090-44e4-481f-bc28-355673607654_ECC--2024-EN.pdf) informs the IPS (2.5.3.6) and log collection design (2.12.3.3) examples. Review approved techniques, scope, change controls, monitoring and retention separately.
- [Saudi NCA OTCC 1:2022, PDF pp. 26 and 32](https://cdn.nca.gov.sa/ar/otcc_en.pdf) informs minimum inter-zone communication (2-4-1-6) and event detection and analysis (2-11-1-7). The probes cover a small sample of paths and one harmless event.
- [IEC 62443-3-2:2020 public scope](https://webstore.iec.ch/en/publication/30727) supports illustrating zones and conduits. Confirm system boundaries, risk assessments, target levels and applicable requirements using licensed text and approved operational evidence. No licensed clauses are reproduced or scored.
- [Cisco SPAN documentation](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/span.html) informs the direction selector. [RFC 5426](https://www.rfc-editor.org/rfc/rfc5426) informs the separation between UDP delivery and collector evidence.

### Release verification

The routed CI entry point includes `tests/sim_assurance.cjs`. Run `python3 tests/verify_assurance.py` with Node installed to compare 1,388 combinations against a separate Python reference model. It checks 12,492 individual outcomes, marker disposition, actual modeled collector arrivals and stored records. Adversarial regressions cover a duplicate host attachment, the distinction between local heartbeat generation and a broken manager feed, a different firewall denying the flow, and log storage through an overly broad rule.

## Service commissioning · project version 5

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/). Export any draft you want to keep before starting an exercise. Both exercises open with a fault and select the first failed check.

### Student exercises

| Exercise | Assignment | Acceptance evidence |
| --- | --- | --- |
| **Commission IT portal** | Find why the staff portal cannot be opened by name. Restore the intended address record and preserve access restrictions. | 7/7 including an HTTP 308 redirect, trusted HTTPS 200, the SSH denial at the designated firewall and a collector receipt. |
| **Commission OT historian** | A fictional operator station rejects the historian certificate. Compare client time, server time and the certificate dates. Restore the time service while keeping cleartext access closed. | 10/10 including trusted HTTPS, a fresh read by the historian and firewall denials for HTTP and three other DMZ sources attempting process access. |

1. Select a check. Compare its status with the packet trace. A TCP handshake can complete even when the client rejects the certificate. Skipped checks never count as a pass.
2. Under **Packet events**, switch **Show** to **Service messages**. Inspect an individual message, the route and the named policy decision. Use **Inspect values** for clock samples, certificate details or syslog text. A cache hit or a skipped check generates no exchange.
3. Use **Edit settings** for the selected service or **Configure services** to see every group. **Apply & run** validates the configuration and starts a fresh session. Recheck the healthy and forbidden paths before exporting a run.
4. Run again to see a bound lease and a DNS cache hit. Advance 60 seconds to expire the default DNS record. Advance 600 more seconds and observe the missing lease before reacquiring it. **Restart client** resets the entire commissioning session, including time and the collector history.
5. Compare **Run saved tests** and **Trace a flow** with **Run checks**. Network tests, probes and resilience drills use the current lease and their own forwarding tables. They test network and transport outcomes. Only commissioning checks evaluate application state. A drill uses a frozen copy of the current addressing.

<details>
<summary>Instructor notes and additional faults</summary>

- IT starts with an A record for `retired.it.test`. Compare the question with the authority's record name. Restore `portal.it.test` and retain the original address. A 503 after a valid TLS decision points to the application.
- OT starts with an unsynchronized stratum 16 source and a client two days behind. Set the time source to stratum 2. Check the TLS decision again and verify the historian can still read the sample. Changing the certificate alone cannot repair time synchronization.
- To test containment, allow only the time server to reach the process source on the modeled Modbus TCP service. The time-server denial must fail even if the historian succeeds. Remove the extra rule, run again and inspect the denial. The exercise has no process-write controls.
- Other faults include exhausted pools, duplicate addresses, DHCPNAK, wrong router or resolver options, silent servers, SERVFAIL, wrong TLS name or issuer, expired dates, stale data, closed TCP listeners and severity filtering. For a transport fault use a cable, port or ordered policy change.

</details>

### Evidence and model boundaries

- **Project state.** Versions 1–4 retain their original models. Version 5 builds on the v4 control plane. Bind individuals under **Device assignments**. Use one unnumbered client cable and one IPv4 interface per service endpoint. Topology or configuration edits, reloading and importing reset runtime state. Export project saves configuration only. Export run saves the applied project, outcomes, per-exchange traces, table snapshots, lease, cache, clock and last 20 collector records. A trace keeps at most 1,600 events and reports omissions.
- **DHCP.** One local server and one client exchange synthetic DISCOVER, OFFER, REQUEST and ACK broadcasts through modeled switch ports. The server's prefix determines the subnet. Occupied slots start at the beginning of the pool. A single ARP probe checks the candidate address and a conflict triggers DECLINE. The lab withholds a lease across an unexpected zone boundary. Expiry clears the lease and DNS cache. No relay, renewal, competing servers, retransmissions or timed probe sequence.
- **DNS.** One authority answers an A question under `.test` over synthetic UDP/53 using the resolver supplied by DHCP. Positive answers use TTL. Zero disables caching. No recursion, negative caching or DNSSEC. A configured IP that does not identify the intended single-interface server fails before a service exchange. No traffic is redirected to another host.
- **Time.** One UDP/123 sample uses four timestamps, a fixed 10 ms in each direction and 2 ms of server processing. Stratum 16 and silence leave the initial clock unchanged. Other samples step the client clock. Acceptance requires an offset within one second of lab UTC. Day zero is 2030-01-01 00:00:00 UTC. Each run advances service time one second. Ethernet tables use an additional tick per exchange. No real wall-clock synchronization, filtering, source selection or clock discipline.
- **HTTP and HTTPS.** Each TCP connection checks the handshake and walks each synthetic data leg through the forwarding engine. Cleartext and secure access are tested separately, so a missing redirect cannot hide an independent HTTPS failure. TLS compares the normalized DNS name with a single DNS SAN, the simulated issuer with a trusted label, and client time with inclusive validity limits. Failure sends an abstract alert before GET. No certificates are loaded. There is no cryptography, path construction, revocation, wildcard matching or wire-format TLS.
- **Policy and OT.** Optional source and destination device IDs narrow ordered zone rules in v5. Positive routed checks require a forward allow at the assigned firewall. Negative checks require a forward denial there. A cable failure or a reset cannot substitute. The OT historian reads a fixed fictional level of 62% from a synthetic process endpoint on a separate reverse connection. A stale sample is 15 minutes old. The three negative connections come from the bound DNS, time and log hosts. These are specific probes, with no exhaustive proof of isolation. No industrial commands, register addressing, real process values or device connections.
- **Syslog.** A synthetic local0 event uses severity 3 for a detected failure and 6 otherwise. A one-way UDP/514 path, collector activity and severity threshold must all succeed. Receiver-side evidence shows whether the collector stored the record. UDP supplies no acknowledgment. The older observation attachment and telemetry graph remain separate.

### Verification and sources

The Node CI entry point `tests/sim_ipv4.test.cjs` includes `tests/sim_services.cjs`. Run `python3 tests/verify_services.py` from the repository root for a separate black-box check with Python and Node. It compares 1,144 combinations of service faults, policy changes and OT permissions with independently calculated outcomes. It also counts HTTPS GET and syslog frames arriving at the modeled recipients. Regression cases cover wrong-zone DHCP and a permit to an individual untrusted DMZ source.

The exercises use selected behavior from these references. Their scores do not establish standards compliance.

- [DHCP](https://www.rfc-editor.org/rfc/rfc2131), [router and DNS options](https://www.rfc-editor.org/rfc/rfc2132), [address conflict detection](https://www.rfc-editor.org/rfc/rfc5227) and [Microsoft DHCP troubleshooting](https://learn.microsoft.com/en-us/windows-server/troubleshoot/troubleshoot-problems-on-dhcp-server).
- [DNS A records and TTL](https://www.rfc-editor.org/rfc/rfc1035), [reserved test names](https://www.rfc-editor.org/rfc/rfc2606) and [NTPv4](https://www.rfc-editor.org/rfc/rfc5905).
- [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110), [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), [service identity](https://www.rfc-editor.org/rfc/rfc9525) and [certificate validity](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5).
- [Syslog](https://www.rfc-editor.org/rfc/rfc5424), [UDP transport](https://www.rfc-editor.org/rfc/rfc5426) and [NIST OT security guidance](https://csrc.nist.gov/pubs/sp/800/82/r3/final).

## Resilience lab release · project version 4

[Open the simulator](https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/sim/), export your draft if needed and choose **Start resilience lab**. The fictional site has an operator, a PLC, three switches, an inspection gateway, two routed paths and a DMZ historian. All probes are local calculations.

### Walk through failure and recovery

1. **Run saved tests** should show **5/5**. The suite checks bidirectional HTTPS through the named firewall, local ICMP, an SSH denial, prevention of a synthetic marker and a deliberately short TTL.
2. In **Failure & recovery**, choose **primary** and the first two-way test. Select **Run drill**. The selected snapshot opens on the backup path. Compare Baseline, Failure detected, Learning and SPF, and Backup active. The west-to-east path should move to `reserveA` and `reserveB`. The switch table shows which port stops discarding, learns and forwards.
3. Repeat with **northA**. The route to 10.10.30.0/24 changes from the north path at cost 30 to the south path at cost 45. Inspect the reverse route and TCP ACK as well. The local PLC stays reachable during the route change. Restoration passes through modeled Init and Exchange stages before the preferred route returns.
4. Try **outside**. This is the historian’s only data connection, so the drill must fail. An unused standby link such as **reserveA** also cannot earn failover credit. Use a test whose original path traverses the cable you selected.
5. Change the northA cost to 60 and repeat the normal trace. The south path should now win. Change the west bridge priority to 32768 to elect east as root. Restore the original settings or reload the example when finished.
6. **Export drill** records the live topology, seven simulated snapshots, all case summaries, observed events for named checks, port states, neighbor states, route candidates and the selected probe's event trace and learned tables. Ordinary test evidence describes the current steady topology separately.

Snapshots run independently with cold MAC and ARP tables. **Return to live topology** restores the interactive session. The exercise does not change the saved cabling. Control edits or a new live trace exit the drill. Simulated stage order carries no claim about time or packet loss on hardware.

### Evidence rules

- A drill needs a saved two-way delivery case and a powered, connected data cable. The selected path must use the cable at baseline, avoid it during successful failover and return to its original request, reply and ACK links after recovery.
- Every saved case must pass at baseline, on the backup path and after recovery. Intermediate stages can show an interruption. A failed probe before the firewall gives no credit for a named firewall denial. Any probe expected to produce a named policy denial or marker block that reaches its protected endpoint fails the drill, even during a transition. Truncated packet evidence also fails the drill.
- The UI reports how many named denials were tested. A connectivity drill with no named negative cases provides no firewall assurance. Use event conditions on the intended device. The tests cover only the specified cases and the selected single failure.

### Scope of the control plane

**Switching.** Direct switch pairs participate in a separate synthetic spanning tree for each VLAN admitted at both ends. Each connected component elects its lowest-priority bridge, with device ID as the deterministic tie break. A non-root chooses its least-cost path and prefers the lower-ranked neighbor on a tie. Designated ports win by root distance then bridge rank. An alternate discards data and cannot learn a source MAC. A learning port can learn but cannot forward. New forwarding ports wait for convergence. During changes the model blocks before opening a new path. The topology map marks links with a non-forwarding end on the inspected VLAN. Loops through out-of-scope transparent devices retain the bounded loop diagnostic.

**Routing.** Cable costs are positive integers up to 65535 and are symmetric. Enable **Transit** on two directly connected routers or policy gateways with distinct addresses on one /30. A reused transit subnet, invalid address pair, power loss or cable failure prevents a full adjacency. Choose **Advertise** on a router's active stub cable to announce its connected subnet. A stub requires one router and an interface. **Off** leaves that cable out of this calculation. Only explicitly advertised stubs propagate. The model computes least-cost paths across active adjacencies, includes the destination stub cost and breaks equal-cost paths by first-hop device ID. An origin ID breaks ties between equally priced advertisements. Changed paths stay pending through the transition. The table shows candidates. A more specific prefix wins, with connected, static and learned routes preferred in that order for ties. A manual static route can still black-hole traffic when its link goes down.

**Limits.** The v4 project supports up to 64 distinct VLANs, 100 devices, 200 links and 100 saved tests. This is a bounded, single-domain learning model. It has no BPDU or link-state message exchange, STP timers, hardware bridge IDs, real OSPF neighbor negotiation, LSAs, DR election, areas, ECMP, authentication or packet-level convergence measurement. The **Full**, **Init** and **Exchange** labels explain phases. The snapshots do not reproduce all protocol transitions. Do not infer production redundancy, compliance or vendor compatibility.

**Compatibility.** Opening older projects keeps their version and forwarding model. **Upgrade Ethernet to resilience** copies an Ethernet v3 configuration into a v4 draft with switch priority 32768, cable cost 10 and link-state routing off. Export the v3 draft first to retain it. For a new site, choose **New resilient topology**. Edit bridge priorities and routing modes under **Control plane**.

**Review and sources.** The Node suite exercises election, VLAN isolation, route withdrawal, ingress learning, fault recovery, firewall evidence and browser state. For an independent graph calculation, run `python3 tests/verify_resilience.py` from the repository root with NetworkX 3.4.2 and Node installed. It uses Floyd–Warshall distances on 500 seeded graphs, separately checking port roles, costs and first hops. NetworkX is optional and is not shipped to the browser.

- [IEEE 802.1Q](https://1.ieee802.org/maintenance/p802-1q-rev/) provides the bridge and VLAN context. [Cisco spanning tree documentation](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5500/sw/layer2/7x/b_5500_Layer2_Config_7x/config_rapid_pvst_.pdf) informs the port-role and state examples.
- [RFC 2328 §10](https://www.rfc-editor.org/rfc/rfc2328#section-10) and [§16.1](https://www.rfc-editor.org/rfc/rfc2328#section-16.1) inform neighbor progression and shortest-path computation. [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) provides context on OT availability and segmentation.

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
- TCP setup uses synthetic sequence and acknowledgment values for HTTP, HTTPS, SSH, RDP, Modbus TCP, OPC UA and MQTT. Listeners are open by default except when the project closes them. A refused connection requires the returning reset to reach the client. A one-way TCP test verifies only the SYN. No persistent TCP connection, retransmission, payload, TLS, teardown or server software is emulated. Other service names remain labels.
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

Version 2 chooses a shortest VLAN path without MAC, ARP, tagged trunks or TCP state machines. Version 3 uses the Ethernet and handshake models above. Version 4 adds the staged control-plane exercises described above. Version 5 adds synthetic application message events and local service state. Version 6 adds dedicated architecture assessments and record correlation. No version simulates physical packets, real STP or OSPF messaging, LAG, route recursion, ECMP, arbitrary dual-stack topologies, IPv4 link-local addressing (169.254/16), general-purpose NAT, /31 or /32 interface schemes, packet timing, bit-level media, encryption or wire-format application payloads. Static forwarding selects the configured longest-prefix route and diagnoses unavailable next hops without automatically choosing less-specific alternatives. Outside v7's tracked private circuits, a cable-down event does not dynamically withdraw a connected/static route or trigger routing failover. Actual routers have additional route-admission and control-plane behavior. Policy state lives for one synthetic trace, including the final ACK for a successful v3 TCP exercise. A routed one-way flow reports only forward success. The selected path is not all possible network paths.

Every piece of equipment is an abstract role. Outside commissioning, DNS, DHCP and NTP remain generic endpoints or service labels. Directory, backup, xIoT, cloud and AI are abstract roles. CMC, SIEM, XDR, FortiManager-like and other consoles are not branded vendor software. Physical media are labels, not vendor port compatibility. The existing guided labs remain the place for maintenance and standards workflows. No code emits packets or connects to real devices. Do not enter operational configurations; use fictional lab data. Real deployment requires approved site-specific maintenance and validation.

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

Remaining engineering work includes timed convergence, protocol messages, multi-area routing, multi-client services, independent device validation, standards-backed acceptance mappings and isolated emulation adapters with licensed images and appropriate compute. GitHub Pages alone cannot run appliance VMs.
