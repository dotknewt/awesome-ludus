# Awesome Ludus Source
Add: `ludus source add https://github.com/dotknewt/awesome-ludus-sauce.git --id awesome-ludus-sauce --force`
Apply a blueprint: `ludus blueprint apply awesome-ludus-sauce/constructing-defense --target-range condef`

## Prerequisites: roles source

The reusable Ansible roles are distributed by the separate
[dotknewt/ludus-roles](https://github.com/dotknewt/ludus-roles) source.
Register it before deploying a blueprint:

```sh
ludus source add https://github.com/dotknewt/ludus-roles --all
```

Ludus may report `UndeclaredDependency` warnings for roles supplied by the
ludus-roles source. These roles are intentionally not repeated in blueprint
`requirements.yml`; the warnings are expected for this source layout.

## Prerequisites: templates source

The Packer templates live in a separate templates-only source,
[dotknewt/ludus-templates](https://github.com/dotknewt/ludus-templates).
Register it and build the templates before you deploy a blueprint:

```sh
ludus source add https://github.com/dotknewt/ludus-templates --all
ludus templates build
```

Blueprints reference templates by their Packer `vm_name` (for example
`no-windows-server-2022-x64-template`). Ludus does not check that the
templates exist, so `tests/test_blueprint_templates_static.py` compares the
blueprints against `tests/fixtures/ludus_templates_names.txt`. Regenerate that
list when the templates source changes.

## Submodule checklist

When adding an upstream Ansible role:

- [ ] Inspect the destination for existing files. If it is an empty directory,
  remove it with `rmdir` before adding the submodule.
- [ ] Register the submodule:
  `git submodule add <repository-url> ansible/roles/<role-name>`.
  Editing `.gitmodules` alone does not register a submodule.
- [ ] Run `git ls-files --stage ansible/roles/<role-name>` and confirm the entry
  has mode `160000`. Its commit must match
  `git -C ansible/roles/<role-name> rev-parse HEAD`.
- [ ] Run `git submodule update --init --recursive`, then
  `git submodule status --recursive`. Confirm there are no `-` (uninitialized),
  `+` (commit mismatch), or `U` (conflict) prefixes.
- [ ] Include both `.gitmodules` and the pinned submodule entry in the parent
  repository commit. Ensure the pinned commit is available from the upstream
  repository so other clones can initialize it.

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
