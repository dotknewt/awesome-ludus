# Constructing Defense

A single-domain detection-engineering lab. A Windows AD forest (`condef.internal`) with an
ADCS server misconfigured for ESC1, Sysmon on every Windows host, a Splunk SIEM collecting
Windows/Linux/Kubernetes telemetry, a Malcolm network-monitoring sensor, a minikube cluster
emitting K8s telemetry, a GitLab CE server, and a docker host running VECTR, Ghostwriter and BloodHound CE.

## Topology

```mermaid
graph TB
  subgraph vlan10["VLAN 10 — condef.internal"]
    DC["DC (.11)<br/>primary-dc · Splunk · Sysmon"]
    CERTER["CERTER (.12)<br/>ADCS ESC1 · Sysmon"]
    WIN11V["WIN11V (.13)<br/>member · Sysmon"]
    WIN11A["WIN11A (.14)<br/>member · Sysmon"]
    linuxa["linuxa (.15)<br/>utility host"]
    linuxv["linuxv (.16)<br/>minikube · K8s telemetry"]
    pcap["pcap (.17)<br/>Malcolm sensor"]
    gitlab["gitlab (.18)<br/>GitLab CE"]
  end

  CERTER -. ESC1 abuse .-> DC
  WIN11A -. attacker workstation .-> DC
  linuxv -- HEC logs --> DC
  linuxv -- forwards --> DC
```

## VMs

| VM      | Template                              | IP   | Role in lab                                   |
|---------|---------------------------------------|------|-----------------------------------------------|
| DC      | win2022-server-x64-template           | .11  | Domain controller, Splunk server, HEC token   |
| CERTER  | win2022-server-x64-template           | .12  | ADCS CA, vulnerable to ESC1                    |
| WIN11V  | win11-22h2-x64-enterprise-template    | .13  | Domain member, Splunk UF                       |
| WIN11A  | win11-22h2-x64-enterprise-template    | .14  | Domain member / attacker workstation          |
| linuxa  | no-debian-13.5-x64-server-template         | .15  | General-purpose Linux host                     |
| linuxv  | no-debian-13.5-x64-server-template         | .16  | minikube cluster + K8s→Splunk telemetry        |
| pcap    | no-debian-13.5-x64-server-template         | .17  | Malcolm network monitoring (64 GB RAM)         |
| gitlab  | debian-12-x64-server-template             | .18  | GitLab CE (8 GB RAM, 4 CPUs)                   |

Templates not built into Ludus come from the separate
[dotknewt/ludus-templates](https://github.com/dotknewt/ludus-templates) source;
see [Prerequisites: templates source](../../README.md#prerequisites-templates-source).
The range config is authoritative for template names.

## GitLab CE

### Repository identity migration

Source-local Linux identities are standardized; see the
[staged migration guide](../../docs/role-identity-migration.md) before updating
an existing installation. Repository names do not prove target-server catalog
compatibility.

The `{{ range_id }}-gitlab` VM runs the `dotknewt.linux_gitlab_ce` role from
the [ludus-roles source](https://github.com/dotknewt/ludus-roles). Ensure the
`debian-12-x64-server-template` template and `dotknewt.linux_gitlab_ce` role are
available on the Ludus server before deploying. Debian 12 follows the role's
documented example and supported-platform metadata.

Access GitLab at `http://gitlab.condef.internal` using the range's DNS resolver;
the DNS rewrite points to `10.{{ range_second_octet }}.10.18`. The role installs
the latest available GitLab CE package and requires internet access during deployment.
Sign in as `root` with the generated password from `/etc/gitlab/initial_root_password`
on the VM; retrieve it after deployment before GitLab removes that file.
The SMTP setting points to localhost; outbound email requires a working mail server.

## Malcolm packet capture bridge

Before deploying Malcolm, configure the host bridge with the ludus-roles bridge
script documented below; the `pcap` VM does not run bridge configuration. On a
single-node Ludus host, the script automatically derives the current range
bridge as `vmbr{{ 1000 + range_second_octet }}`; no bridge name is hardcoded in
the automated path. It enables promiscuous mode and sets the bridge ageing time
to `0`, then installs an ifupdown2 interface-up hook that reapplies both settings
whenever that range bridge comes up.

The script changes the bridge on the Ludus/Proxmox host through one local,
privilege-escalated execution even though it is assigned to `pcap`. It supports
single-node Ludus only and does not create bridges, restart networking, or
configure individual VLANs independently.

To apply or reapply these settings directly on the host once the range bridge
exists, follow the [bridge role guide](https://github.com/dotknewt/ludus-roles/blob/main/ansible/roles/ludus_bridge_promisq/README.md)
and run its wrapper **on the single-node Ludus/Proxmox host**, with Ansible installed:

```sh
cd /path/to/ludus-roles/ansible/roles/ludus_bridge_promisq
BRIDGE_NUM=3 ./configure-bridge.sh
```

Replace `3` with this range's numeric `range_second_octet` allocation (1–254),
not its textual range ID. This example configures `vmbr1003` (`1000 + 3`).
The playbook runs locally on the host and requires the bridge to already exist.

Removing the role or deleting this blueprint's range does not remove its
persistent host hook. Before deleting the range or reusing its numeric
allocation, follow the bridge role's exact
[retirement procedure](https://github.com/dotknewt/ludus-roles/blob/main/ansible/roles/ludus_bridge_promisq/README.md#retiring-a-range-or-this-role).

## Credentials

- Domain admin: `condef.internal\domainadmin` / `Temp1234!!`
- Splunk (`http://dc:8000`): `condef` / `Temp1234!!`
- Malcolm (`https://pcap:443`): `condef` / `Temp1234!!`
- Linux hosts: `debian` / `debian`

## Manual post-deploy steps

The `manual-scripts/` directory holds PowerShell run **on the DC** after the range deploys.
They are not wired into any role — run them by hand (or copy them onto the DC and execute):

1. `create-shares.ps1` — creates AD users `OlaBruker` / `OlaAdmin`, 15 folders under
   `C:\Shares\Share1..15`, and SMB shares `Logs1..15`.
2. `kerberoast-telemetry.ps1` — creates `OU=Kerberoast` and users with SPNs so Kerberoasting
   generates telemetry.

## Known issues

### RANGE-001 review scope (2026-10-28)

The current `range-config.yml` is authoritative for this scoped review;
the older topology and operational notes elsewhere in this README were not
comprehensively refreshed by RANGE-001.

- The standalone Linux VM runs `dotknewt.splunk_forwarder` before
  `dotknewt.linux_logging`;
  logging explicitly depends on that forwarder and requests `splunkfwd` as
  its Laurel reader. The runner retains its existing forwarder/K3s/logging
  prerequisites.
- Shared Windows event inputs and Linux Laurel monitors remain in
  `global_role_vars`. Logging-policy GPO links retain the role's category-list
  structure with explicit target and boolean enabled/enforced values.
- Container telemetry remains **K3s pod logs only**, from `/var/log/pods`.
  GitLab Docker-job log collection is deliberately deferred; the Docker
  executor is unchanged. Pod-log collection does not imply Docker-job coverage.
- Review references: [official configuration guide](https://docs.ludus.cloud/docs/configuration)
  and [range schema](https://docs.ludus.cloud/schemas/range-config.json), accessed
  2026-10-28. Schema checks establish structure, not role execution order in a
  particular installed Ludus version or successful event delivery.
- No live deployment or guest probes were performed. Installed role identities,
  reader creation at the logging boundary, GPO LDAP/SYSVOL access and application,
  and actual event delivery remain unverified and require separate authorization.

### Earlier notes (not re-reviewed by RANGE-001)

- **Domain name mismatch (GPO deploy).** `role_gpo_deploy` and both manual scripts target
  `CONDEF.local`, while this range deploys `condef.internal`. As shipped, `role_gpo_deploy`'s
  `New-GPLink -Target "dc=condef,dc=local"` will fail on this range. Either fix the role/scripts
  to use `condef.internal` before deploying, or deploy a `condef.local` forest instead. Copied
  as-is from the original environment.
- **Internet needed on the DC during deploy.** `role_gpo_deploy` downloads `CondefGPO.zip` from
  GitHub at runtime. The DC's `testing.block_internet` is `true` for snapshot testing — the role
  runs during the normal deploy (not testing mode), but confirm the DC has egress when it runs.
- **`k8s_cluster_name: "minkube"`** in `role_vars` is a typo carried over from the original
  (role default is `minikube`); left unchanged to preserve behavior parity.
