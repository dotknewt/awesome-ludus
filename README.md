# Awesome Ludus Source

## Quick start

1. Add this source: `ludus source add https://github.com/dotknewt/awesome-ludus --id awesome-ludus`.
   In the installer, select **Detect Evil** and the templates listed in its
   [range configuration](blueprints/detect-evil/range-config.yml), including
   the router template. Ludus installs the blueprint's declared Ansible roles
   and collections automatically.
2. Build the templates with `ludus templates build` and wait until the
   required images are ready (`ludus templates list`).
3. Create a range from the blueprint:
   `ludus range create -r detect-evil -n "Detect Evil" --from-blueprint awesome-ludus/detect-evil`.
4. Deploy the range: `ludus range deploy -r detect-evil`.

## Prerequisites

Use a Ludus 2 server and CLI with
[source and git submodule support](https://docs.ludus.cloud/docs/using-ludus/sources#submodules).
Build the templates referenced by your blueprint before deploying its range.

## Related sources

- [ludus-templates](https://github.com/dotknewt/ludus-templates) provides the
  same Packer templates as a standalone source.
- [ludus-roles](https://github.com/dotknewt/ludus-roles) provides the reusable
  Ansible roles for standalone installation. You do not need to register it
  to install a blueprint from awesome-ludus.

## Templates

The Packer templates ship with this source under `templates/`. That directory
is a git submodule of
[dotknewt/ludus-template-files](https://github.com/dotknewt/ludus-template-files);
Ludus fetches it when it registers this source. The installer adds the
selected template definitions; build the images separately:

```sh
ludus templates build
```

For a working copy, clone with `git clone --recurse-submodules`, or run
`git submodule update --init` in an existing checkout. Change a template in
ludus-template-files, then update the pointer here with
`git submodule update --remote templates` and commit it.

Blueprints reference templates by their Packer `vm_name` (for example
`windows-server-2022-x64-no-standard-template`). Ludus does not check that the
templates exist, so `tests/test_blueprint_templates_static.py` compares the
blueprints against the names found in `templates/`. Regenerate
`tests/fixtures/ludus_roles.yml` and `tests/fixtures/ludus_role_contracts.yml`
from the `ludus-roles` source when its role catalogue or contracts change, and
update each fixture header to the source commit SHA.

## Blueprint requirements

Ludus installs external Ansible roles and collections from the blueprint's
`requirements.yml` when you add the blueprint from this source.

- Declare upstream roles and collections in `requirements.yml` and follow the
  [version rules in the authoring guide](docs/instructions/ludus-authoring.md#reusable-role-design).
  Off-Galaxy roles must include `src`.
- Declare each reusable `dotknewt.*` role with its namespaced `name`,
  `src: https://github.com/dotknewt/<role_name>`, and an exact version tag or
  an existing `release-<MAJOR>` branch as `version`.
- Blueprint-specific roles belong in `ansible/roles/` and must include
  `meta/version.yml`.

## Configure the host packet capture bridge

Once the range bridge exists, use the
[bridge role guide](https://github.com/dotknewt/ludus-roles/blob/main/ansible/roles/ludus_bridge_promisq/README.md)
to run its wrapper **on the single-node Ludus/Proxmox host**, with Ansible installed:

```sh
cd /path/to/ludus-roles/ansible/roles/ludus_bridge_promisq
BRIDGE_NUM=3 ./configure-bridge.sh
```

Replace `3` with your range's numeric `range_second_octet` allocation (1–254),
not its textual range ID. This example selects `vmbr1003` (`1000 + 3`).
The playbook runs locally on the host, enables promiscuous mode, sets bridge
ageing time to `0`, and installs a persistent interface-up hook to reapply those
settings. The bridge must already exist.

See the [bridge role documentation](https://github.com/dotknewt/ludus-roles/blob/main/ansible/roles/ludus_bridge_promisq/README.md)
for host prerequisites and the hook retirement procedure.
