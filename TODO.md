# TODO

Statuses: proposed, ready, in-progress, blocked, done. "Ready" means
sufficiently defined, not authorized to execute.

## Docs
- [ ] **DOCS-001 - proposed:** Create project setup instructions that can be fed to an agent to configure and install MCPs and skills. Selected for implementation 2026-12-08; design pending.
    - https://gitlab.com/badsectorlabs/ludus-mcp; replace `<YOUR_API_KEY>` with `{file:~/<PATH_TO_A_FILE>}`;gitignored if inside repo
    - https://gitlab.com/badsectorlabs/ludus-skills;install to project if not already present

## Roles
- [ ] **ROLES-001 - proposed:** Evaluate https://github.com/FNNDSC/ansible-gnome-remote-desktop for inclusion. Evaluation selected 2026-12-08; this item does not authorize adding the role.

## Tests
- [ ] **TESTS-001 - in-progress:** Stop repository-wide tests from hardcoding blueprint names, so deleting or renaming a blueprint does not break the suite.
    - Outcome: `python3 -m unittest discover -s tests` passes or fails on the blueprints that exist. Removing or renaming a blueprint directory needs no edit under `tests/`.
    - Evidence (2026-12-03): `tests/test_constructing_defense_static.py` sets `BLUEPRINT = ROOT / "blueprints" / "constructing-defense"` and reads its `range-config.yml` in `setUpClass`. That blueprint no longer exists, so the class errors on every run. The generic tests (`test_blueprint_roles_static.py`, `test_blueprint_templates_static.py`) already discover blueprints with `blueprints/*/range-config.yml` and are not affected.
    - Scope: tests under `tests/` that name one blueprint; the `KNOWN_MISSING` allowlist in `tests/test_blueprint_templates_static.py`, which is keyed by blueprint name; how per-blueprint suites in `blueprints/<id>/tests/` are discovered and run; the test commands in `DEVELOPER.md`.
    - Confirmed requirements: rules that apply to every blueprint stay in `tests/` and iterate over the blueprints found on disk. Contracts specific to one blueprint live in `blueprints/<id>/tests/`, so they are deleted or renamed together with the blueprint.
    - Acceptance: no file under `tests/` contains a literal blueprint ID outside fixtures built by the test itself; a check fails when an allowlist names a blueprint that does not exist; one documented command runs the repository-wide tests and every blueprint's own suite; renaming `detect-evil` in a scratch copy leaves the repository-wide suite green.
    - Decisions (2026-12-08): the constructing-defense contracts are dropped with their test file (operator). Per-blueprint suites are run by a small runner script, following `tools/run_role_static_tests.py` in ludus-roles.
    - Not part of this item: the errors in `test_role_metadata_static.py` and `test_role_version_static.py`, which come from the missing `ansible/roles` directory rather than from a blueprint name.

## Splunk
- [ ] **SPLUNK-001 - proposed:** Evaluate optional Windows Security event exclusions after collecting a baseline.
    - Decide separately whether the 4662, 566, and 5145 C$ exclusions are warranted by event volume, noise, and detection value; document the rationale for each decision.
    - Before applying filters, verify XML field/regex behavior with separately authorized native keep/drop control events and confirm distinct blacklist keys do not override one another.
    - Depends on a deployed Windows logging pipeline and representative unfiltered logs. Keep every exclusion disabled until explicitly approved; this item does not authorize live evaluation or enabling filters.
    - See [Windows Splunk design](superpowers/specs/2026-10-20-ludus-windows-splunk-logging-design.md).
- [ ] **SPLUNK-002 - proposed:** Defer optional HEC for a reusable server role. Desired outcome: optionally configure secure HEC on `8088` with a securely managed token while preserving existing Kubernetes/application consumers and native UF delivery on `9997` unchanged. Dependencies: future default-index, TLS, and token-handling decisions plus official documentation verification. Later work requires static tests and separately authorized live delivery tests; this is explicitly deferred and does not authorize execution. See [Splunk HEC setup](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-data-with-http-event-collector/set-up-and-use-http-event-collector-in-splunk-web) and the legacy role reference; do not copy its secret-output script behavior.
    - Note (2026-12-08): `ludus_splunk_server` in ludus-roles already ships an optional HEC app (`tasks/hec.yml`, `ludus_splunk_server_hec_enabled`). Review whether this item is still open.
- [ ] **SPLUNK-003 - blocked:** Evaluate optional SILK channel autoconfiguration for the consolidated Windows forwarder. Scope: only consider adding opt-in input-driven SILK channel configuration after the merged Windows forwarder has passed separately authorized basic live installation and convergence verification; no implementation or automatic subscription is authorized by this item. Acceptance: document the supported opt-in contract and producer/channel assumptions; add focused static coverage; after separate authorization, verify native channel-present and channel-absent behavior and resulting event routing without changing the default Security/Sysmon inputs. Dependency: basic merged Windows forwarder functionality must first be live-verified on an authorized target and the user must approve the feature contract. Until then, omit SILK from examples and keep this item blocked.
- [ ] **SPLUNK-004 - proposed:** Add opt-out installation of the PSTree splunk app (https://github.com/murchisd/splunk_pstree_app) when installing ludus_splunk_server. Selected for implementation 2026-12-08; design pending.
- [ ] **SPLUNK-005 - proposed:** Configure an appropriate default date-time format so search results display like `2026-10-21T15:30:54.825+02:00`, not `10/21/26 3:30:54.825 PM`. Selected for implementation 2026-12-08; design pending.
- [ ] **SPLUNK-006 - proposed:** Extend ludus_splunk_server to generate an `Encryption Key` (https://help.splunk.com/en/splunk-cloud-platform/mcp-server-for-splunk-platform/2.2/set-up-and-connect-to-splunk-mcp-server/manage-encrypted-tokens-for-splunk-mcp-server). Selected for implementation 2026-12-08; design pending.
- [ ] **SPLUNK-007 - proposed:** Modify ludus_splunk_server to set `allowedDomainList`. Selected for implementation 2026-12-08; design pending.
