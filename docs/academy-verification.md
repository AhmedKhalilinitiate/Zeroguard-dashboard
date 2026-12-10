# ZeroGuard education and architecture release verification

Scope: public dashboard entry, four Academy tracks, synthetic browser labs, the architecture workspace, the standards register and the independent credential guide. See local fixtures and CI for deterministic regression inputs.

| Area | Required evidence |
| --- | --- |
| Dashboard, intel and workbook | Existing browser, matcher, source integrity and intake suites; verify dashboard navigation, the four learning areas and links resolve on production. Live update completeness is tracked separately from dashboard availability. |
| Topology and controls | Blank, healthy and seeded fault scenarios; copper/fiber mismatch and occupied port rejection; VLAN, gateway, allow/deny, local flows, role placement, IDS/IPS, endpoint behavior, management activation and rollback, event forwarding and report downloads. |
| Operations | Primary-only outage and routed rejection; same-VLAN traffic continues; prewired peer supports routed access; unsupported hop blocked, guarded maintenance hop, failed health check, snapshot recovery. Vendor timing and firmware not modeled. |
| Standards | Four pack inventories, mapped vs evidence/open state, OT/IT isolation, optional exclusions with approval, unique identifiers, imported scope, download. ISO/IEC and ISA/IEC require an authorized baseline rather than hidden equivalencies. |
| Credential roadmaps | IT, OT, xIoT and AI links, issuer destinations and distinctions between a professional certification and an assessed certificate program. |
| UX | Keyboard-accessible step links, labeled horizontally scrollable topology, text cable and status evidence, mobile input sizing and separation of Academy and Architecture entry points. |

No production outage, load test, vendor POC, third-party exam booking, or formal WCAG conformance assertion. Browser tests exercise fictional scenarios and do not certify real installations.

A live Chrome check at 1363×936 discovered that the sticky navigation outgrew the viewport and the Architecture Builder button could sit below the screen. The sidebar now scrolls independently on desktop and mobile; test direct navigation through the sidebar, not only deep links.
