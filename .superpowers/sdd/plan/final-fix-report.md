# Final fix report

## ludus-roles

- I2: Corrected the bridge role checkout paths from awesome-ludus to
  ludus-roles. File:
  `ansible/roles/ludus_bridge_promisq/README.md:26,45`. Tests:
  `python3 -m unittest discover -s tests` -> 12 tests, OK, 1 skipped.
- I3: Documented the installed identity `dotknewt.linux_splunk_server`,
  replaced the broken migration link with the GitHub URL, and stated AGPL-3.0-
  or-later licensing with curi0usJack MIT-derived portions and the retained MIT
  notice. File:
  `ansible/roles/linux_splunk_server/README.md:194-218`. Tests:
  `python3 -m unittest discover -s tests` -> 12 tests, OK, 1 skipped.
- M1: Updated role identities and bridge test paths to namespaced
  `dotknewt.*` identities and the `ludus_bridge_promisq` directory. Files:
  `ansible/roles/ludus_install_malcolm/README.md:81`,
  `ansible/roles/ludus_install_minikube/README.md:35`,
  `ansible/roles/linux_install_docker/README.md:34`,
  `ansible/roles/linux_logging/README.md:163`,
  `ansible/roles/ludus_bridge_promisq/README.md:114`,
  `ansible/roles/splunk_forwarder/README.md:100`,
  `ansible/roles/linux_splunk_server/README.md:138`,
  `ansible/roles/windows_sysinternals/README.md:61`, and
  `ansible/roles/ludus_bridge_promisq/tests/README.md:20-32`. Tests:
  `python3 -m unittest discover -s tests` -> 12 tests, OK, 1 skipped.

## awesome-ludus

- I1: Added the role contract fixture values from ludus-roles SHA
  `71642b975f3bb29e1a48f7da1b876fe17f845cb2`, updated both fixture headers,
  and added the profile-agreement test. Files:
  `tests/fixtures/ludus_role_contracts.yml:1-116`,
  `tests/fixtures/ludus_roles.yml:1`, and
  `tests/test_deployment_evidence.py:107-121`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M3: Documented the separate reusable roles source and the boundary for
  blueprint-specific roles. File: `AGENTS.md:17`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M4: Documented regeneration of both ludus-roles fixtures and their source
  commit headers. File: `README.md:40-43`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M5: Added the ordered quick start for roles source, templates source,
  template build, this source, blueprint apply, and range deploy. File:
  `README.md:3-9`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M6: Added five directory renames and the Ludus server
  `localRoleName`/`0eae8f0` explanation for namespaced source roles. File:
  `docs/role-identity-migration.md:31-49`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M7: Replaced the incorrect pcap VM bridge-role claim with host-side
  ludus-roles bridge script guidance. Files:
  `blueprints/constructing-defense/README.md:64-74` and
  `blueprints/detect-evil/README.md:71-81`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- M8: Included names after `dotknewt.` in the fixture identity set used by
  the internal role reference prefix check. File:
  `tests/test_role_metadata_static.py:36-74`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.
- T5: Removed the unreachable `continue` after `self.fail`. File:
  `tests/test_blueprint_roles_static.py:230-234`. Tests:
  `python3 -m unittest discover -s tests` -> 59 tests, OK, 1 expected failure.

## Assigned test output

- `python3 -m unittest discover -s tests`:
  `Ran 59 tests in 0.605s`; `OK (expected failures=1)`.
- `python3 -m unittest discover -s blueprints/detect-evil/tests`:
  `Ran 6 tests`; `FAILED (errors=2)`. The two existing runner lookup errors
  remain the baseline expected detect-evil result.
