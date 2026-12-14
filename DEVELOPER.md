# Developing awesome-ludus

This file covers work on the blueprints and tests in this repository. Work on
a template or a reusable role is documented in the repository that owns it:

- Templates: [ludus-template-files DEVELOPER.md](https://github.com/dotknewt/ludus-template-files/blob/main/DEVELOPER.md)
- Reusable roles: [ludus-roles DEVELOPER.md](https://github.com/dotknewt/ludus-roles/blob/main/DEVELOPER.md)

## Working copy

Clone with `git clone --recurse-submodules`, or run
`git submodule update --init` in an existing checkout. `templates/` is a
submodule of ludus-template-files; this repository only stores the pointer.
After a template change is pushed there, update the pointer here as described
in [Changing a template](https://github.com/dotknewt/ludus-template-files/blob/main/DEVELOPER.md#changing-a-template).

## Blueprint documentation

Each blueprint has a `README.md` in its own directory, linked from the
blueprint table in the root [README](README.md). Put there everything a user
must know to use the blueprint correctly, even when another repository owns
the detail (for example a role that has to be run on the Ludus host). State
the required steps in the blueprint README and link to the owning repository
for reference material. Notes for people changing a blueprint go in a
`DEVELOPER.md` next to it.

## Blueprint requirements

Ludus installs external Ansible roles and collections from the blueprint's
`requirements.yml` when the blueprint is added from this source.

- Declare upstream roles and collections in `requirements.yml` and follow the
  [version rules in the authoring guide](docs/instructions/ludus-authoring.md#reusable-role-design).
  Off-Galaxy roles must include `src`.
- Declare each reusable `dotknewt.*` role by its namespaced `name`. A role on
  Ansible Galaxy needs nothing else. Add
  `src: https://github.com/dotknewt/<role_name>` only for a role that is not
  on Galaxy yet, or to install one straight from its repository. Set
  `version` only to hold a role back.
- Blueprint-specific roles belong in `ansible/roles/` and must include
  `meta/version.yml`.

## Agent setup

`opencode.json` starts the Ludus MCP server for OpenCode sessions in this
checkout. It reads the server URL and API key from two files in `~/.secrets/`.
To create them and to install the Ludus skills, hand
[docs/instructions/agent-setup.md](docs/instructions/agent-setup.md) to your
agent or follow it yourself.

## Tests

```sh
.venv/bin/python scripts/run_tests.py
```

Create the environment first using
[instructions/dev-tools.instructions.md](instructions/dev-tools.instructions.md).
The runner executes the repository-wide suite and each blueprint suite that
exists. Each blueprint keeps its own suite in `blueprints/<id>/tests/`.

Blueprints reference templates by their Packer `vm_name` (for example
`windows-server-2022-x64-no-standard-template`). Ludus does not check that the
templates exist, so `tests/test_blueprint_templates_static.py` compares the
blueprints against the names found in `templates/`.

Regenerate `tests/fixtures/ludus_roles.yml` and
`tests/fixtures/ludus_role_contracts.yml` from the `ludus-roles` source when
its role catalogue or contracts change, and update each fixture header to the
source commit SHA.
