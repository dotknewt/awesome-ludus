# Detect Evil

Detection-engineering lab with an Active Directory domain, AD CS ESC1, Splunk
SIEM, Malcolm network monitoring, Sysmon and Windows event forwarding, plus a
Linux host with audit logging.

## Deploy

```sh
ludus source add https://github.com/dotknewt/awesome-ludus --id awesome-ludus
ludus templates build
ludus range create -r detect-evil -n "Detect Evil" --from-blueprint awesome-ludus/detect-evil
ludus range deploy -r detect-evil
```

Ludus installs the roles and collections in `requirements.yml` and the
templates named in `range-config.yml` automatically.

## Virtual machines

| VM | Template | Purpose |
| --- | --- | --- |
| `<range_id>-pcap` | `debian-13-x64-no-server-template` | Malcolm network capture |
| `<range_id>-splunk` | `ubuntu-24.04-x64-no-server-template` | Splunk Enterprise |
| `<range_id>-dc` | `windows-server-2025-x64-no-standard-template` | Domain controller |
| `<range_id>-adcs` | `windows-server-2025-x64-no-standard-template` | AD CS with ESC1 |
| `<range_id>-win11` | `windows-11-25h2-x64-no-enterprise-template` | Workstation |
| `<range_id>-linux` | `debian-13-x64-no-server-template` | Linux host with audit logging |
| `<range_id>-router` | `debian-13-x64-no-server-template` | Range router |

## Required: configure the host packet capture bridge

Malcolm on the `pcap` VM only sees the traffic of the other VMs when the
range bridge on the Ludus host is promiscuous and has an ageing time of `0`.
Ludus does not set this, and the blueprint cannot: the change is made on the
Proxmox host, not in a VM. Do it once the range bridge exists, that is after
the first deploy has created the range network.

The [`ludus_bridge_promisq`](https://github.com/dotknewt/ludus_bridge_promisq#readme)
role does this. It supports single-node Ludus only.

1. SSH to the Ludus/Proxmox host. It needs Ansible 2.16 or newer, `ip`,
   `jq`, sudo, and ifupdown2 (`ifquery`, `addon_scripts_support=1` and the
   `/etc/network/if-up.d` directory). The
   [role guide](https://github.com/dotknewt/ludus_bridge_promisq#readme) has
   read-only commands to check these first.
2. Get the role onto the host and run its wrapper:

   ```sh
   git clone --branch 2.0.0 https://github.com/dotknewt/ludus_bridge_promisq
   cd ludus_bridge_promisq
   BRIDGE_NUM=3 ./configure-bridge.sh
   ```

   Replace `3` with the range's numeric `range_second_octet` allocation
   (1-254), not its textual range ID. This example selects `vmbr1003`
   (`1000 + 3`).

   `range_second_octet` is an undocumented Ludus range variable. Its value
   is the range number, which this command prints for the range created
   above:

   ```sh
   ludus range list --details -r detect-evil --json | jq ".rangeNumber"
   ```

   It is also the second octet of the range network: a range on
   `10.3.0.0/16` has range number `3`.
3. Check that the hook exists and is executable (again for allocation `3`):

   ```sh
   sudo ls -l /etc/network/if-up.d/ludus-configure-bridge-vmbr1003
   ```

   The wrapper exits without running Ansible when the live bridge already
   has the requested settings, even if the hook is missing. Without the hook
   the settings are lost at the next interface-up or reboot.

The playbook runs locally on the host, enables promiscuous mode, sets the
bridge ageing time to `0`, and installs a persistent interface-up hook that
reapplies those settings. The bridge must already exist.

### Before deleting the range

The hook stays on the host when the range is deleted, and would then
configure a later range that reuses the same allocation. Before deleting this
range or reusing its allocation, and while the range still exists, follow
[Retiring a range or this role](https://github.com/dotknewt/ludus_bridge_promisq#retiring-a-range-or-this-role)
in the role guide.

## Optional scripts

`manual-scripts/` holds PowerShell scripts to run by hand on the domain
controller after the deploy:

- `create-shares.ps1` creates two AD users and 16 SMB shares.
- `kerberoast-telemetry.ps1` creates accounts with service principal names to
  generate Kerberoast-like telemetry.
