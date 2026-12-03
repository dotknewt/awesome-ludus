# Awesome Ludus Source

## Quick start

1. Add the roles source: `ludus source add https://github.com/dotknewt/ludus-roles --all`
2. Add this source, which also installs its templates: `ludus source add https://github.com/dotknewt/awesome-ludus-sauce.git --id awesome-ludus-sauce --force`
3. Build the Ludus templates: `ludus templates build`
4. Apply a blueprint: `ludus blueprint apply awesome-ludus-sauce/constructing-defense --target-range condef`
5. Deploy the range: `ludus range deploy -r condef`

## Prerequisites: roles source

The reusable Ansible roles are distributed by the separate
[dotknewt/ludus-roles](https://github.com/dotknewt/ludus-roles) source.
Register it before deploying a blueprint:

```sh
ludus source add https://github.com/dotknewt/ludus-roles --all
```

Each blueprint's `requirements.yml` also declares the `dotknewt.*` roles it
uses, with the role repository as `src` and a pinned tag as `version`.

## Templates

The Packer templates ship with this source under `templates/`. That directory
is a git submodule of
[dotknewt/ludus-template-files](https://github.com/dotknewt/ludus-template-files);
Ludus fetches it when it registers this source. Registering installs the
template definitions; build the images separately:

```sh
ludus templates build
```

The same templates are available without the blueprints from the
[dotknewt/ludus-templates](https://github.com/dotknewt/ludus-templates) source.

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

## Requirements and role sources

- Declare upstream Ansible roles and collections in each blueprint's
  `requirements.yml`. Do not add a version to an upstream role; see
  `docs/instructions/ludus-authoring.md`. Off-Galaxy roles must include `src`.
- Reusable `dotknewt.*` roles come from the per-role repositories behind the
  `ludus-roles` source. Declare each one a blueprint uses with `name`,
  `src: https://github.com/dotknewt/<role_name>` and an exact tag as `version`.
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
