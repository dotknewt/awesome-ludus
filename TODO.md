# TODO

## Docs
- [ ] Create project setup instructions that can be fed to an agent to configure and install MCPs and skills
    - https://gitlab.com/badsectorlabs/ludus-mcp; replace `<YOUR_API_KEY>` with `{file:~/<PATH_TO_A_FILE>}`;gitignored if inside repo
    - https://gitlab.com/badsectorlabs/ludus-skills;install to project if not already present

## Roles
- [ ] Add opt-out installation of the PSTree splunk app (https://github.com/murchisd/splunk_pstree_app) when installing ludus_splunk_server
- [ ] **SPLUNK-001 — proposed:** Evaluate optional Windows Security event exclusions after collecting a baseline.
    - Decide separately whether the 4662, 566, and 5145 C$ exclusions are warranted by event volume, noise, and detection value; document the rationale for each decision.
    - Before applying filters, verify XML field/regex behavior with separately authorized native keep/drop control events and confirm distinct blacklist keys do not override one another.
    - Depends on a deployed Windows logging pipeline and representative unfiltered logs. Keep every exclusion disabled until explicitly approved; this item does not authorize live evaluation or enabling filters.
    - See [Windows Splunk design](superpowers/specs/2026-10-20-ludus-windows-splunk-logging-design.md).

## Tests
- [ ] **TESTS-001 - proposed:** Stop repository-wide tests from hardcoding blueprint names, so deleting or renaming a blueprint does not break the suite.
    - Outcome: `python3 -m unittest discover -s tests` passes or fails on the blueprints that exist. Removing or renaming a blueprint directory needs no edit under `tests/`.
    - Evidence (2026-12-03): `tests/test_constructing_defense_static.py` sets `BLUEPRINT = ROOT / "blueprints" / "constructing-defense"` and reads its `range-config.yml` in `setUpClass`. That blueprint no longer exists, so the class errors on every run. The generic tests (`test_blueprint_roles_static.py`, `test_blueprint_templates_static.py`) already discover blueprints with `blueprints/*/range-config.yml` and are not affected.
    - Scope: tests under `tests/` that name one blueprint; the `KNOWN_MISSING` allowlist in `tests/test_blueprint_templates_static.py`, which is keyed by blueprint name; how per-blueprint suites in `blueprints/<id>/tests/` are discovered and run; the test commands in `DEVELOPER.md`.
    - Confirmed requirements: rules that apply to every blueprint stay in `tests/` and iterate over the blueprints found on disk. Contracts specific to one blueprint live in `blueprints/<id>/tests/`, so they are deleted or renamed together with the blueprint.
    - Acceptance: no file under `tests/` contains a literal blueprint ID outside fixtures built by the test itself; a check fails when an allowlist names a blueprint that does not exist; one documented command runs the repository-wide tests and every blueprint's own suite; renaming `detect-evil` in a scratch copy leaves the repository-wide suite green.
    - Open questions: whether the constructing-defense contracts (bridge role ordered before Malcolm, README documents the bridge hook) are still wanted for `detect-evil`, which no longer assigns `ludus_bridge_promisq` in its range config, or should be dropped with the test file; whether per-blueprint suites should be picked up by one discovery entry point or by a small runner script.
    - Not part of this item: the errors in `test_role_metadata_static.py` and `test_role_version_static.py`, which come from the missing `ansible/roles` directory rather than from a blueprint name.

## Splunk
- [ ] **SPLUNK-001 — proposed:** Evaluate optional Windows Security event exclusions after collecting a baseline.
    - Decide separately whether the 4662, 566, and 5145 C$ exclusions are warranted by event volume, noise, and detection value; document the rationale for each decision.
    - Before applying filters, verify XML field/regex behavior with separately authorized native keep/drop control events and confirm distinct blacklist keys do not override one another.
    - Depends on a deployed Windows logging pipeline and representative unfiltered logs. Keep every exclusion disabled until explicitly approved; this item does not authorize live evaluation or enabling filters.
    - See [Windows Splunk design](superpowers/specs/2026-10-20-ludus-windows-splunk-logging-design.md).
- [ ] **SPLUNK-002 — proposed:** Defer optional HEC for a reusable server role. Desired outcome: optionally configure secure HEC on `8088` with a securely managed token while preserving existing Kubernetes/application consumers and native UF delivery on `9997` unchanged. Dependencies: future default-index, TLS, and token-handling decisions plus official documentation verification. Later work requires static tests and separately authorized live delivery tests; this is explicitly deferred and does not authorize execution. See [Splunk HEC setup](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-data-with-http-event-collector/set-up-and-use-http-event-collector-in-splunk-web) and the legacy role reference; do not copy its secret-output script behavior.
- [ ] **SPLUNK-003 — blocked:** Evaluate optional SILK channel autoconfiguration for the consolidated Windows forwarder. Scope: only consider adding opt-in input-driven SILK channel configuration after the merged Windows forwarder has passed separately authorized basic live installation and convergence verification; no implementation or automatic subscription is authorized by this item. Acceptance: document the supported opt-in contract and producer/channel assumptions; add focused static coverage; after separate authorization, verify native channel-present and channel-absent behavior and resulting event routing without changing the default Security/Sysmon inputs. Dependency: basic merged Windows forwarder functionality must first be live-verified on an authorized target and the user must approve the feature contract. Until then, omit SILK from examples and keep this item blocked.
- [ ] Configure an appropriate default date-time format so search results display like `2026-10-21T15:30:54.825+02:00`, not `10/21/26 3:30:54.825 PM`

### New
- [ ] Create or reuse existing kubernetes installer role (https://github.com/NetPenguins/ludus_k3s)
- [ ] Create gitlab builder/runner/worker roles (targeting docker/kubernetes as well as "native")
- [ ] Create ludus role for https://github.com/S3N4T0R-0X0/BEAR-C2
- [ ] Improve existing flarevm role using official documentation: https://github.com/mandiant/flare-vm
- [ ] Improve existing commandovm role using official documentation: https://github.com/mandiant/commando-vm
