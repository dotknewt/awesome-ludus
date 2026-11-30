# linux_splunk_server

Installs Splunk Enterprise on Linux for Ludus ranges and configures its
receiving port. Its canonical source-local role identity is
`linux_splunk_server`; this identity change does not alter the installation
lifecycle.

## Shared inputs

Set values common to the server and forwarders once in range-level
`global_role_vars`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `splunk_version` | `10.6.1.1` | Splunk release |
| `splunk_build` | `b2ae2962645c` | Splunk release build |
| `splunk_accept_license` | `false` | Must be explicitly `true` before the role runs |
| `splunk_receiver_port` | `9997` | Receiver port configured for forwarders |

The false license default is intentional. The role asserts explicit acceptance
before any existing task, including installation or configuration.

## Server-only inputs

| Variable | Default | Purpose |
| --- | --- | --- |
| `splunk_server_download_token` | empty | Optional download token |
| `splunk_server_install_dir` | `/opt` | Installation parent directory |
| `splunk_server_home` | `/opt/splunk` | Existing installation/configuration home |
| `splunk_server_admin_user` | `admin` | Server administrator username |
| `splunk_server_admin_password` | `Changeme1!` | Server administrator password |
| `splunk_server_web_port` | `8000` | Web UI port |
| `splunk_server_mgmt_port` | `8089` | Management port |
| `splunk_server_license_file` | empty | Optional license file path |
| `splunk_server_enable_boot_start` | `true` | Enable systemd boot start |
| `splunk_server_disable_popups` | `true` | Disable first-login UI tours |

## Optional owned HEC app

HEC management is opt-in and scoped to one marked app under
`{{ splunk_server_home }}/etc/apps/{{ splunk_server_hec_app }}`. The role does
not publish credentials as facts and does not configure collectors. Callers
must map the endpoint, index, and token explicitly into each collector role.

| Variable | Default | Purpose |
| --- | --- | --- |
| `splunk_server_hec_enabled` | `false` | Manage the owned HEC app |
| `splunk_server_hec_validate` | `false` | Send one authenticated acceptance event after convergence |
| `splunk_server_hec_app` | `ludus_hec` | Stable owned app identity |
| `splunk_server_hec_port` | `8088` | HEC listener port; integer or ASCII-decimal string, 1..65535 |
| `splunk_server_hec_ssl_enabled` | `true` | Use Splunk's shared management/HEC TLS setting |
| `splunk_server_hec_server_cert` | empty | Optional existing certificate path readable by Splunk |
| `splunk_server_hec_token_name` | `ludus-container-logs` | Stable owned token stanza name |
| `splunk_server_hec_token` | empty | Required caller-supplied token when enabled |
| `splunk_server_hec_indexes` | `[]` | Required unique indexes owned by this app |
| `splunk_server_hec_default_index` | empty | Required member of the owned index list |
| `splunk_server_hec_validation_endpoint` | empty | Exact reachable `/services/collector/event` URL required for validation |
| `splunk_server_hec_validate_certs` | `true` | Verify the validation endpoint certificate |
| `splunk_server_hec_ca_path` | empty | Optional CA bundle on the Splunk/validation host |

Example role variables (use an external secret mechanism for the token):

```yaml
splunk_server_hec_enabled: true
splunk_server_hec_app: ludus_hec
splunk_server_hec_token_name: ludus-container-logs
splunk_server_hec_token: "{{ externally_supplied_hec_token }}"
splunk_server_hec_indexes:
  - container_logs
splunk_server_hec_default_index: container_logs
splunk_server_hec_validate: true
splunk_server_hec_validation_endpoint: https://splunk.example.test:8088/services/collector/event
splunk_server_hec_validate_certs: true
splunk_server_hec_ca_path: /etc/ssl/certs/lab-ca.pem
```

Preflight uses the bounded role-local `filter_plugins/hec_config.py` parser to
inventory every raw stanza in every on-disk `inputs.conf`/`indexes.conf`,
including repeated definitions that lose precedence, and to correlate each
`btool --debug` stanza/key/value with its source file. Vendor defaults may be
overridden. For Splunk 10.6.1.1, both
`system/default/inputs.conf` and
`apps/splunk_httpinput/default/inputs.conf` are bound to their exact
checksum-verified package-member SHA256 values before raw or effective
classification; the legacy vendor-path classifier argument grants no trust, and
a missing or modified pinned file fails before writes. Leading `indexes.conf` settings
outside an explicit stanza retain implicit-global provenance and do not create
index ownership. Compatible administrator-managed global listener values may be
shared, but incompatible listener values, external reuse of either the token
stanza name or secret token value, requested indexes defined outside the owned
app, cluster-peer context, unmarked paths, and ownership identity changes fail
before write. App, token-name, or index-set migration is intentionally not
automatic. Parser findings never include the token value and all token-bearing
classification remains under `no_log`.

Owned directories use mode `0700`; markers and configuration use `0600` and the
observed running Splunk identity. Token-bearing operations suppress logs and
diffs. Normal runs render protected candidates and compare them with active
files. When replacement is required, a protected pending-restart intent is
persisted before either active file is replaced. Each post-write expected value
is then correlated with its exact effective stanza and source before the HEC
restart topic is notified. A failed replacement or effective check retains the
pending marker and never flushes a newly queued restart. The marker remains
through restart and process/TCP readiness, carrying interruption forward to the
next successful run. An unchanged rerun with no pending marker performs no
HEC-triggered restart. The legacy and HEC notification topics share one handler
pair, so one flush cannot restart Splunk twice.

After any verified restart, process and TCP listener readiness are checked.
These readiness checks are not authenticated ingestion and do not establish
searchability. Optional validation sends one identified event with the configured
token and index and requires both HTTP 200 and parsed HEC JSON code `0`. It proves
HEC acceptance only - not indexing/searchability, parsing, or end-to-end delivery.
Validation is disabled by default because it writes an event.

Check mode performs preflight and reports a plan without creating files,
restarting Splunk, invoking a mutating Splunk CLI action, or sending an event. It
does not claim that a not-yet-created app is effective. Setting either management
switch back to `false` is cessation of management, not teardown: the role does
not delete indexes/data, remove the app, revoke or rotate tokens, or stop a
listener. Those operations require a separately reviewed migration/removal path.

Example:

```yaml
# Illustrative fragment only; not a complete runnable range config.
# Hostname, template, network, and other VM fields are intentionally omitted.
global_role_vars:
  splunk_version: "10.6.1.1"
  splunk_build: "b2ae2962645c"
  splunk_accept_license: true
  splunk_receiver_port: 9997

ludus:
  - vm_name: "{{ range_id }}-splunk"
    # Canonical source-local ID; verify it is installed on the target before use.
    roles:
      - linux_splunk_server
    role_vars:
      splunk_server_admin_password: "ReplaceThisLabPassword!"
```

## Splunkbase add-ons

The role fetches pinned archives from an operator-published source, verifies
their SHA256 values, and unpacks enabled add-ons into
`{{ splunk_server_home }}/etc/apps/`.

| Package | App directory | Version | File name | SHA256 | Switch |
| --- | --- | --- | --- | --- | --- |
| Splunk Common Information Model | `Splunk_SA_CIM` | `8.8.0` | `splunk_CIM_app.tgz` | `5a3ffb7657a15bb065aacd280296cf74511ad8b6311327bcb1db65c0530c7836` | `splunk_server_cim_enabled` |
| Splunk Add-on for Microsoft Windows | `Splunk_TA_windows` | `12.0.0` | `splunk-add-on-for-microsoft-windows_1200.spl` | `685971810d9e5dfa0db2b9737feb6aaee07957b79fdd3aef62329c7fdcb49723` | `splunk_server_ta_windows_enabled` |
| Splunk Add-on for Sysmon | `Splunk_TA_microsoft_sysmon` | `5.0.1` | `splunk-add-on-for-sysmon_501.spl` | `e02c0a5801b714f5be4f570348727c3ba60d2b332d6e810d3ea8f5e568c7fe38` | `splunk_server_ta_sysmon_enabled` |

| Variable | Default | Purpose |
| --- | --- | --- |
| `splunk_server_addons_dir` | `smb://192.0.2.3/readonlyshare/SplunkApps/` | Anonymous SMB source or an absolute server-local directory |
| `splunk_server_addons_missing` | `fail` | Fail for missing archives, or warn and skip them with `skip` |
| `splunk_server_addons_cache_dir` | `/opt/splunk-addons` | Cache for downloaded archives and install markers |
| `splunk_server_default_search_indexes` | `[main, wineventlog, sysmon]` | Search indexes written to `role_admin` |

The default source is the Ludus file share. A missing or unreachable archive
fails when `splunk_server_addons_missing` is `fail`; `skip` prints a warning
and continues with available archives. A checksum mismatch always fails.
Setting an add-on switch to `false` stops management but does not uninstall an
already-installed app. When the search index list is nonempty, the role sets
`srchIndexesDefault` to the semicolon-separated list.

### Publishing the archives

```text
# once, as a Ludus admin
ludus range deploy -t share
# after downloading the three packages from Splunkbase
ssh debian@192.0.2.3 mkdir -p /srv/samba/readonlyshare/SplunkApps
scp splunk_CIM_app.tgz \
    splunk-add-on-for-microsoft-windows_1200.spl \
    splunk-add-on-for-sysmon_501.spl \
    debian@192.0.2.3:/srv/samba/readonlyshare/SplunkApps/
```

See the [Ludus file share documentation](https://docs.ludus.cloud/docs/using-ludus/file-share#usage).
The range firewall must allow the Splunk server to reach `192.0.2.3`.
The archives are Splunk-licensed and are not shipped in this repository.
The search-default task uses `community.general.ini_file`, so the community.general collection must be available to the Ansible controller; this availability is not verified on a Ludus server.

Evidence is static: catalog values, task wiring, archive absence, and
documentation are checked by `tests/test_addons_static.py`. SMB fetching,
installation, restart, checksum behavior, and live search results are
**not verified**.

## Role identity and attribution

The source-local canonical identity is `linux_splunk_server`, matching both
the directory and `galaxy_info.role_name`. Current repository examples use this
identity for the source-local role. Older references such as
`dotknewt.ludus_splunk_server`, `ludus_splunk_server`, and `ludus_splunk` are
historical aliases, not current source-local role names. Installed server
identity compatibility remains **not verified**; confirm the identity reported
by the target Ludus server before migrating a deployed range. See the staged
[role identity migration guide](../../../docs/role-identity-migration.md).

This role was previously supplied through the stale
`curi0usJack/ludus_splunk` Git submodule mapping. The supplied local files declare
MIT (the README's license notice and role metadata); no separate `LICENSE` file
was supplied. The upstream source revision is not established here, and no
provenance audit is claimed. `galaxy_info.author: dotknewt` is maintainer
metadata, not a claim of sole authorship.

## Index configuration limitation

There is no general server index-list input. The existing tasks still create
their hard-coded `wineventlog` and `sysmon` indexes, except that they skip a name
explicitly owned by the enabled HEC app. `splunk_server_hec_indexes` belongs only
to the isolated HEC subflow; an old caller value such as
`ludus_splunk_server_indexes` remains unsupported. Client index names are not
automatically aligned.

The HEC contract was researched for the selected Splunk Enterprise 10.6.1.1 and
fails closed if HEC is requested with another version. HEC convergence does not
repair the role's unrelated license lifecycle: supplying a license still invokes
the existing license task, which swallows its failure. Runtime installation,
precedence behavior, check-mode behavior, restart ordering, and selected-version
compatibility are not established by static checks.
