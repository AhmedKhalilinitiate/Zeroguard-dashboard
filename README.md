# ZeroGuard Pro v6 — Threat Intelligence Operations

[Deception lab guide](docs/deception.md) · Local Dilepis triage, synthetic IT/OT/xIoT containment and private architecture options.

A responsive, source-attributed, security intelligence dashboard that updates **automatically** using scheduled GitHub Actions. Built by Ahmed Khalil.


**Executive CVE triage:** the overview and the explicit Priority sort share a deterministic, snapshot-only ordering: confirmed CISA KEV adds 50, valid EPSS (0–1) contributes up to 20 and valid CVSS (0–10) up to 20; ties use newest date then CVE ID. Missing or invalid numeric scores contribute zero to this ordering, not a verified zero score. The vulnerability explorer still starts newest-first. This is a search/triage heuristic, not an official risk score or action decision, and asset applicability, business impact, exposure, control effectiveness and feed freshness must be verified separately. See [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/using-epss) and [FIRST CVSS guidance](https://www.first.org/cvss/v4.0/user-guide.html).

## What works

- **CISA KEV:** validated catalog of vulnerabilities with confirmed real-world exploitation, due dates, vendor remediation instructions and ransomware-campaign indication.
- **NVD:** incrementally ingests recently modified CVEs and attaches official CVSS/vector scores when available. NVD's API may rate-limit requests; failures are visible in Source health.
- **FIRST EPSS:** attaches real 30-day exploitation probabilities, where available, in batches.
- **OT/ICS:** groups relevant vulnerabilities using conservative keywords and separately displays CISA ICS RSS advisories. Classification is indicative, not a formal determination of affected equipment.
- **Threat news:** sourced, dated headlines from CISA and selected security publishers.
- **IOC intelligence:** URLhaus's public recent malicious URL feed. Dangerous URLs are rendered as inert text rather than clickable links.
- **Web UI:** KPI overview, top risk prioritization, live source freshness and health, searchable/paginated CVE tables, filtering/sorting, CVE detail with evidence links, local bookmarks, CSV export, responsive mobile navigation.
- **Unscored stays unscored:** no fabricated CVSS, EPSS, ATT&CK, zero-day status, actor attribution or patch deployment claims.
- **Scheduled updates:** `.github/workflows/update-intelligence.yml` runs **every two hours** plus manual dispatch. The browser fetches the published snapshot every 15 minutes while open.


## Asset exposure assessment (v7)

Select **Asset exposure** in the left navigation. The workspace imports asset inventories **locally inside the browser**: no asset data is transmitted to ZeroGuard or committed to GitHub.

Supported formats:
- CSV with `name,version,vendor,purl,cpe,host,criticality,exposure` (only `name`, PURL or CPE is necessary; a download template is available).
- JSON arrays or `{"assets":[...]}`.
- CycloneDX JSON software bills of materials (`components`).
- SPDX JSON documents (`packages`).

Import up to 5,000 assets / 5 MB, or add assets individually. Select **Run assessment**, then filter findings or download a CSV report. Imported data remains in memory and is cleared by page reload or **Clear inventory**.

### Interpretation and safety
- **Version match** means a source-backed package identity/PURL or comparable CPE identity matched an affected-version expression. It is a triage *candidate*, not a proof of exploitability.
- **Needs verification** means the product appears related but version or applicability evidence is insufficient.
- Only limited numeric version conditions are evaluated (`<`, `<=`, `>`, `>=`, `=`). Unsupported pre-release, ecosystem-specific or complex constraints stay unknown. Complex NVD CPE Boolean applicability and environment-specific conditions require manual verification.
- The matcher does not inspect live hosts, detect runtime configurations, authenticate to assets, or guarantee exhaustive CVE coverage. Missing findings never imply the asset is secure.
- Priority is a **local heuristic** informed by CISA KEV, CVSS, EPSS, asset criticality and exposure. It is not an authoritative risk score.

Tests: `node tests/matcher.test.cjs` and `node tests/browser.test.cjs` (the latter needs `jsdom@26`).

## Electrical substations: native Excel inventories

In **Asset exposure**, import multiple `.xlsx` files directly from the customer questionnaire used by the two Riyadh substation inventories. Files are processed in memory inside the browser; they are never uploaded to GitHub or a server.

- Reads *Substation Name*, *Asset Type*, *Asset Qty.*, *Vendor Name*, *Model Number*, *Firmware Number*, *Panel Name*, and the room-section headings from worksheets.
- Supports multiple files at once (each row is an equipment line item; quantity is retained, **not** interpreted as individual serial-numbered devices).
- Automatically selects **OT substations: vendor + model research screening** for these files.
- **Model-referenced lead** means a manufacturer AND distinctive model reference occurs in the CVE's affected-system or description data; without firmware and applicability evidence it is not a confirmed impacted device.
- **Vendor-only lead** is a broader investigative lead: same manufacturer, but no reliable model correlation. Do NOT treat as vulnerability on the inventoried system.
- With missing manufacturer/model, no automatic matching is claimed. Source files in this format may leave firmware entirely blank.
- Users can switch to *Installed asset/version assessment* when evidence supports specific firmware matching; this is still conservative and incomplete for complex industrial CPE conditions.

Native Excel parsing uses built-in browser ZIP decompression and XML parsing, requires a recent modern browser, supports ordinary OOXML `.xlsx` (not password-protected or legacy `.xls`), and does not evaluate formulas. If an Excel file is not recognized, use the downloadable CSV template or pre-normalize it.

Security operations must verify affected models, firmware, exposure, vendor bulletins and change windows prior to remediation. OT searches never send packets to substation controllers or other devices.

## Evidence-first, nonintrusive OT investigation

Use **Asset exposure → OT substations: vendor + model research screening** and import the local substation Excel files. ZeroGuard now provides two **independent** dimensions: source-evidence applicability confidence and **investigation priority**, based only on information present in the vulnerability source and *explicitly provided* criticality/exposure context. No firmware inference, live controller connection, automatic patching, or scanning.

The **OT investigation and evidence register** provides missing asset-evidence counts, OT owner, review due dates, recorded evidence IDs, investigation status and six compensating-control categories. Controls default to *Not assessed*. **Evidence verified** requires a non-empty supporting reference; no actual validation of that evidence is claimed. Investigations and assets remain in browser memory, not on GitHub. Export **assessment JSON** to preserve and later restore the work, or **investigation CSV** for review. An unexported assessment disappears on page reload. Store downloaded reports under your organization's authorized OT document-handling rules.

Supporting guidance: NIST SP 800-82 Rev.3 and CISA's OT asset inventory/foundations guidance emphasize safety, passive data sources, operational constraints and cautious change control. Sources and applicability must still be confirmed by an authorized OT engineer.

## Cybersecurity Academy, Defender Handbook and Labs (v11)

ZeroGuard now contains a **self-hosted, original training environment** with no external learning platform required. It is separate from the live intelligence collector: the Academy, glossary, quiz engine and lab simulator ship as static JavaScript and CSS files in this repository.

**Cyber Academy** contains 12 guided modules with lessons and multiple-choice knowledge checks across networking, defensive operations, ethical testing, and OT/ICS security. A score of 70% or higher completes each knowledge check. The content is original; Network+/Security+-style describes foundational topics only. ZeroGuard is not endorsed by CompTIA or an accredited certification provider.

**Defender Handbook** contains 37 searchable entries about IP networking, subnets, routes, TLS, identity, vulnerabilities, SIEM, threat evidence, engineering practices, OT protocols, zones, substation protection environments, incident response, cloud and ethical assessment. All explanations and key points are embedded in `academy-data.js` and can be used without external reference sites.

**IT and OT Labs** contain 13 standalone, resettable fictional scenarios with synthetic hosts, network diagrams, logs, objectives, scored command transcripts and hints. Tracks include Network+ concepts, Security+ concepts, ethical IT testing and OT/ICS defense. For example:
- Network: routing and return paths, ACL review, DNS, DHCP.
- Security operations: administrative identity hardening, authentication incident triage, TLS review.
- Ethical IT testing: **mock** web query boundary assessment and scoped synthetic service enumeration.
- OT/ICS: zone-conduit controls, passive Modbus write investigation, vendor remote-access session review and station recovery readiness.

**Important safety boundary:** every terminal command is matched against the scenario's internal allowlist. The simulator executes **no operating-system commands, socket operations, live scans, exploits, PLC writes, real firewall changes or remote connections**. All IP addresses, roles, logs and outcomes inside labs are fictional. Do not assume simulated findings correspond to a real site.

**Network Toolbox** provides an offline IPv4 CIDR calculator and a filterable port/protocol reference. It never probes any address.

### Educator usage

1. Go to **Cyber Academy**, choose a topic, read related reference entries and complete its knowledge check.
2. Launch the linked lab or open **IT & OT Labs** directly. Choose a track, read the scenario, type `help` for allowed commands and `status` for mission objectives.
3. Perform the safe simulated investigation. Use `hint` when needed, or **Reset** to replay the exercise. Export the text transcript for a classroom review.
4. Use **Export progress** to keep a local copy of completed lessons/labs. Progress is stored in this browser's local storage; it is not uploaded to GitHub or a server. Clearing browser data removes local progress.
5. An optional same-origin service worker pre-caches the application shell for study after an initial successful online visit. **Live CVE/IOC intelligence is deliberately not cached by the service worker** and may be unavailable offline.

### Regression testing

```bash
node tests/academy.test.cjs
# After installing jsdom@26 in a test environment:
node tests/academy.browser.test.cjs
```

The tests verify the existence and internal consistency of all lessons and handbook entries, that every lab can be completed, no arbitrary shell/network commands are accepted, and that handbook search, quizzes, lab reset/completion, subnet calculation and port lookup work in a browser DOM harness.

### Current learning-platform limitations

The exercises are **synthetic learning simulations**, not functional packet forwarding, real virtual machines, containers or internet-connected targets. They teach safe reasoning, evidence interpretation, defensive workflows and controlled remediation. They should not be represented as a full real-network emulator or a substitute for vendor-specific OT training. The offline shell requires an initial online load and supported browser service workers.



## OT Creator Research, xIoT Academy and AI Defense Academy

ZeroGuard now provides dedicated **OT Security**, **xIoT & Connected Systems** and **AI Security & Defensive AI** pages, alongside the general Cyber Academy and field handbook.

- **xIoT:** original courses and synthetic labs covering device identity/provisioning, MQTT topic authorization, firmware signing and OTA releases, wireless commissioning, connected facilities, and lifecycle management.
- **AI security:** original courses and lab simulations for model/tool trust boundaries, indirect prompt injection, retrieval poisoning, agent permission control, model provenance, evaluation and SOC evidence verification.
- **OT:** additional document-first asset investigation and cyber-physical safety escalation lessons and labs.
- **Defense-first safety model:** every learning simulation uses an internal allowlist of commands and fictional nodes. It performs no shell execution, network traffic, PLC writes, wireless probing or automated actions against real equipment.
- **Source provenance:** the OT Academy includes a local-only creator-source review ledger, topic taxonomy, curator verification status, and rights evidence gate. The built-in source map is distinct from local curator notes.

### Mike Holcomb content — Phase 1 status

**Initial defensive curriculum map completed using live public research on 2026-12-10.** The OT Academy lists 13 attributed references with companion exercises. No third-party videos, transcripts or lab files are bundled or embedded.

- [Phase 1 review and teaching paths](docs/research/ot-creator-phase1.md)
- [Source catalog](docs/research/ot-creator-source-catalog.json)

The local review form remains available for new source candidates. It does not fetch material or verify rights by itself.

### Production and traffic readiness

See [measured snapshot size, performance decisions, and release gates](docs/production-scale.md).

### Educator pathways

Use dedicated pages for track-specific sequencing, open each original lesson in the Academy and complete the matching synthetic lab. Knowledge checks and lab scores remain browser-local. Keep training exports and any collected curator source notes under your organization's data-handling rules.

### New checks

```bash
node tests/advanced_academy.test.cjs
# In the GitHub CI job (requires jsdom@26):
node tests/advanced_academy.browser.test.cjs
```

## Deployment

1. In GitHub **Settings → Pages**, select **GitHub Actions** as the build/deployment source.
2. The existing `Deploy ZeroGuard to GitHub Pages` workflow deploys `main` on every push.
3. Under **Actions → Update verified threat intelligence**, select **Run workflow** to generate the initial snapshot immediately; subsequent refreshes are scheduled every two hours.
4. Actions needs **Read and write permissions** for `GITHUB_TOKEN` to commit `data/intelligence.json.gz` and `data/status.json`. On protected branches, the collector's push may be blocked; configure an approved automation branch/PR flow instead.
5. Open the deployed GitHub Pages URL. Until the first successful ingestion, the UI gives a clear unavailable-data message instead of inventing sample results.

All feeds use public HTTPS endpoints. **No API credentials are required**, but source availability and NVD rate limits affect how much enrichment is available.

## Development and tests

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
python scripts/ingest.py
python scripts/validate.py
node tests/integrity.test.cjs
node tests/app.test.cjs
python scripts/snapshot_store.py materialize  # local legacy URL; don't commit raw file
python -m http.server 8080
```

Then open `http://localhost:8080`. The compressed canonical snapshot is committed at `data/intelligence.json.gz`. The custom Pages artifact verifies and reconstructs the original bytes at the public `data/intelligence.json` URL. If GitHub Settings → Pages still publishes from the main branch, it instead exposes the tracked gzip and the dashboard securely reads that representation; choose GitHub Actions publishing to restore the legacy raw endpoint. The browser verifies compressed or materialized bytes against the status manifest; the data collector needs internet access. The front end uses plain HTML/CSS/JS with **no frontend runtime dependencies**.

## Architecture

```
GitHub Actions (every 6h)
       ├── CISA KEV JSON (required)
       ├── NVD CVE v2 REST (bounded incremental ingestion)
       ├── FIRST EPSS API (batched)
       ├── Security publisher RSS / CISA ICS
       └── abuse.ch URLhaus recent CSV
                 ↓
        Validated JSON snapshot
          data/intelligence.json.gz (tracked)
          data/intelligence.json (verified Pages output)
                 ↓
         GitHub Pages static site
          index.html + styles.css + app.js
                 ↓
       Browser (polls every 15 min)
```

**Data quality:** A failed required KEV retrieval exits without overwriting the last snapshot. Optional source failures are recorded in `sources`. NVD CVSS and EPSS enrichment from the prior snapshot may persist after a failed update; these are the latest *successfully retrieved* values, not automatically current. Previously collected CVEs are retained; historical point-in-time snapshots and a full NVD backfill are not provided. NVD collection is bounded to 40 requests per normal run (up to 100 during catch-up), resumes a fixed modified-date window from a persisted cursor, and reports incomplete windows explicitly. Upstream changes during offset pagination may still affect coverage. Rejected CVEs and records without remaining source evidence are excluded from active views. Advisory revisions are reconciled only when retrieved; historical withdrawals outside connected feed windows may be missed. No complete coverage or exhaustive applicability claim is made.

**Zero-day evidence:** Headlines that contain “zero-day” are labeled *reported mentions*. No headline is treated as proof of zero-day exploitation. KEV membership confirms exploitation, not when exploitation started relative to patch availability.

**Threat actor profiles and MITRE ATT&CK:** Not shown because no reliable evidence-based attribution feed is connected. They must not be inferred from CVE identifiers.

**Limitations:** This is a threat-intelligence **triage** interface, not an asset scanner, EDR, SIEM, patch deployment agent, complete vulnerability inventory or guaranteed near-real-time alerting service. For enterprise use, implement asset-aware matching, authenticated audit logs, RBAC, and a controlled ingestion service. GitHub schedule delays and upstream rate limits are expected; always check Source health before acting.

## Troubleshooting

- **Data unavailable:** run the update workflow and inspect its logs. Pages deployment follows a successful snapshot commit to main.
- **Stale snapshot:** check the update workflow, repository write permissions and KEV endpoint access.
- **EPSS/NVD not available:** inspect source errors in the Source health page; the app keeps missing fields explicitly unknown.
- **Local testing:** serve via HTTP, not `file://`, because the browser must fetch `data/intelligence.json`.

### Free learning paths

The [role-based practice workbook](academy-pathways.html) works without JavaScript, a login, or a threat-intelligence download. It offers seven defensive learning paths, a cross-role tabletop and a reusable evidence worksheet. Each case pairs a learner deliverable with a self-scoring rubric and relevant primary sources. The mock records are fictional. External training may have separate eligibility or registration.

### Security Architecture Studio

Open the [OT commissioning lab](network-lab.html?track=ot) or the [enterprise IT POC lab](network-lab.html?track=it). Both run entirely in the browser on a fixed fictional rack. Connect copper and fiber ports, configure access VLANs and default gateways, test ordered firewall rules, trace sessions and export a repeatable JSON acceptance report. The architect handoff distinguishes simulated network controls from POCs that still require a vendor or isolated test environment. No real traffic or appliance firmware is executed.

Both tracks include a synthetic security-controls chain. An IDS on the mirrored source switch can notify a central sensor console without changing delivery; an inline IPS on an allowed routed session can stop the synthetic test marker. IT endpoint containment and OT operator escalation are different outcomes. NMS availability and SIEM forwarding are shown separately. The FortiManager/Panorama selector models compatible policy staging, activation and rollback, not vendor software.

### Architecture standards coverage

The [coverage register](standards-coverage.html) indexes official NIST CSF 2.0, Saudi NCA ECC and OTCC assessment identifiers, and the active NIST SP 800-53 Rev. 5 OSCAL catalog. It separates lab evidence, user-recorded evidence, design mappings, open gaps and approved-scope exclusions. Import an authorized custom baseline by identifier and export the full local review. See [provenance and methodology](docs/standards-coverage.md) before relying on any denominator.

The dashboard's **Architecture Builder** tab opens the OT and IT workbenches, where architects can annotate zones with vendor-neutral device roles and optional named models. The maintenance lab can take a firewall offline, demonstrate the effect of a prewired standby, and rehearse backup, approved version hops, failed restart checks and recovery. The versions are fictional and role placement is documentary. No production upgrade path, appliance compatibility, or uninterrupted failover is inferred.

The [vendor-neutral credential roadmaps](academy-credentials.html) link the IT, OT, xIoT and AI Academy tracks to issuer requirements, no-cost defensive exercises, and role-specific next steps. ZeroGuard does not award these independently assessed credentials.
