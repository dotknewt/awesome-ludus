# TODO

Statuses: proposed, ready, in-progress, blocked, done. "Ready" means
sufficiently defined, not authorized to execute.

## Docs
- [x] **DOCS-001 - done (2026-12-08, `e303f57`):** Create project setup instructions that can be fed to an agent to configure and install MCPs and skills. Design approved 2026-12-08: committed `opencode.json` reading the key and server URL from files in `~/.secrets/`, plus `docs/instructions/agent-setup.md`.
    - Evidence: `opencode.json` has the shape of the working Home entry and resolves to the same URL (`https://ludus:8080`, confirmed by the operator) and key file. The skills install step was run in a scratch directory and writes `.agents/skills/` and `skills-lock.json`, both ignored.
    - Not verified: `opencode mcp list` from this checkout showing `ludus-mcp` connected; the session that wrote this could not run the OpenCode CLI or see `~/.secrets/ludus-url`.
    - https://gitlab.com/badsectorlabs/ludus-mcp; replace `<YOUR_API_KEY>` with `{file:~/<PATH_TO_A_FILE>}`;gitignored if inside repo
    - https://gitlab.com/badsectorlabs/ludus-skills;install to project if not already present

## Roles
- [ ] **ROLES-001 - blocked:** Give Ubuntu desktop VMs (24.04 and later) RDP access with https://github.com/FNNDSC/ansible-gnome-remote-desktop.
    - Decision (2026-12-08): reference the upstream role `fnndsc.gnome_remote_desktop` from the blueprint's `requirements.yml`; first user is the orchestrator VM of detect-evil, which is added to the blueprint as deployed in the `dxe` range. No fork unless a live trial on Ubuntu 26.04 needs one.
    - State (2026-12-08): blueprint change merged as `0b36050` (detect-evil 1.1.0). Static checks pass, including the official range-config schema. Not verified: the role on Ubuntu 26.04 under Ludus and an RDP login; both need a live deploy.
    - Live trial (2026-12-08, Ludus 2.3.11, `dxe-orchestrator`, role at upstream `master`, one `user-defined-roles` cycle limited to this role and VM): failed, nothing changed on the VM. The display-manager check passed (GDM3). The task "Assert NIC is connected using NetworkManager" failed: `ens18` is not connected through NetworkManager, which upstream requires (gnome-remote-desktop issue 285).
    - Blocker: decide how Ubuntu desktop VMs get their NIC managed by NetworkManager (template or a preparatory role), then authorize another cycle. Until then the detect-evil blueprint's orchestrator VM fails at this role, and the `dxe` range config on the server carries the role and is in state ERROR.
    - Operator decision (2026-12-08): leave blocked; no probe and no revert. Both VMs were powered off again.
    - This item does not authorize a further live deploy.

## Tests
- [x] **TESTS-001 - done (2026-12-08, `4ef8add`):** Repository-wide tests no longer hardcode blueprint names.
    - Changes: dropped `tests/test_constructing_defense_static.py`; `tests/test_blueprint_names_static.py` fails when a file under `tests/` contains the ID of a blueprint on disk; `KNOWN_MISSING` rejects blueprints that do not exist; `.venv/bin/python scripts/run_tests.py` runs `tests/` and every `blueprints/<id>/tests/`; environment setup is in `instructions/dev-tools.instructions.md`.
    - Evidence: runner result `tests`: 61 run, 2 failures, 5 errors, 1 skipped; `blueprints/detect-evil/tests`: 4 run, OK. Renaming `detect-evil` in a scratch copy gave the same `tests/` result set. The guard and allowlist checks failed on injected probes and passed after reverting them.
    - Not green: the 5 errors are TESTS-002 and the 2 failures are BLUEPRINT-001, both below. Neither depends on a blueprint name in `tests/`.
- [ ] **TESTS-002 - proposed:** `tests/test_role_metadata_static.py` and `tests/test_role_version_static.py` error with `FileNotFoundError` (5 errors) because `ansible/roles` does not exist. Outcome: the suite passes when the repository vendors no blueprint-specific roles and still checks them when it does.
- [ ] **BLUEPRINT-001 - proposed:** `blueprints/basic-analysis/requirements.yml` does not declare the `ansible.windows` and `community.windows` collections that `dotknewt.ludus_sysinternals` needs; `test_collections_for_ludus_roles_declared` fails for both (2 failures). Outcome: the blueprint declares them with the versions Ludus pins.

## Splunk
- [ ] **SPLUNK-001 - proposed:** Evaluate optional Windows Security event exclusions after collecting a baseline.
    - Decide separately whether the 4662, 566, and 5145 C$ exclusions are warranted by event volume, noise, and detection value; document the rationale for each decision.
    - Before applying filters, verify XML field/regex behavior with separately authorized native keep/drop control events and confirm distinct blacklist keys do not override one another.
    - Depends on a deployed Windows logging pipeline and representative unfiltered logs. Keep every exclusion disabled until explicitly approved; this item does not authorize live evaluation or enabling filters.
    - See [Windows Splunk design](superpowers/specs/2026-10-20-ludus-windows-splunk-logging-design.md).
- [ ] **SPLUNK-002 - proposed:** Defer optional HEC for a reusable server role. Desired outcome: optionally configure secure HEC on `8088` with a securely managed token while preserving existing Kubernetes/application consumers and native UF delivery on `9997` unchanged. Dependencies: future default-index, TLS, and token-handling decisions plus official documentation verification. Later work requires static tests and separately authorized live delivery tests; this is explicitly deferred and does not authorize execution. See [Splunk HEC setup](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-data-with-http-event-collector/set-up-and-use-http-event-collector-in-splunk-web) and the legacy role reference; do not copy its secret-output script behavior.
    - Note (2026-12-08): `ludus_splunk_server` in ludus-roles already ships an optional HEC app (`tasks/hec.yml`, `ludus_splunk_server_hec_enabled`). Review whether this item is still open.
- [ ] **SPLUNK-003 - blocked:** Evaluate optional SILK channel autoconfiguration for the consolidated Windows forwarder. Scope: only consider adding opt-in input-driven SILK channel configuration after the merged Windows forwarder has passed separately authorized basic live installation and convergence verification; no implementation or automatic subscription is authorized by this item. Acceptance: document the supported opt-in contract and producer/channel assumptions; add focused static coverage; after separate authorization, verify native channel-present and channel-absent behavior and resulting event routing without changing the default Security/Sysmon inputs. Dependency: basic merged Windows forwarder functionality must first be live-verified on an authorized target and the user must approve the feature contract. Until then, omit SILK from examples and keep this item blocked.
- [ ] **SPLUNK-004 - in-progress:** Add opt-out installation of the PSTree splunk app (https://github.com/murchisd/splunk_pstree_app) when installing ludus_splunk_server. Design approved 2026-12-08: Splunkbase app 5721 version 2.1.0 as a fifth add-on catalog entry with switch `ludus_splunk_server_pstree_enabled`. Archive on the share: `pstree-for-splunk_210.tgz`, SHA256 `336419e50e9a947610ed444d64ac1ef0526f8be8ed82c6fe582fd2583ada8a35` (operator, 2026-12-08).
- [ ] **SPLUNK-006 - in-progress:** Extend ludus_splunk_server to generate an `Encryption Key` (https://help.splunk.com/en/splunk-cloud-platform/mcp-server-for-splunk-platform/2.2/set-up-and-connect-to-splunk-mcp-server/manage-encrypted-tokens-for-splunk-mcp-server). Design approved 2026-12-08: create the key once through `/services/mcp_token/key-pair`, never delete it.
- [ ] **SPLUNK-007 - in-progress:** Modify ludus_splunk_server to set `allowedDomainList`. Design approved 2026-12-08: `alert_actions.conf` `[email]`, new input defaulting to `allow_all`.
