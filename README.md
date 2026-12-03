# Awesome Ludus Source

*Requires Ludus v2*

A [Ludus source](https://docs.ludus.cloud/docs/using-ludus/sources) of range
blueprints.

## Quick start

1. Add this source: `ludus source add https://github.com/dotknewt/awesome-ludus --id awesome-ludus`.
   - Ansible roles and collections declared in a selected blueprint's `requirements.yml` and templates declared in its `range-config.yml` are installed automatically.
2. Build the templates with `ludus templates build`.
3. Create a range and apply a blueprint: `ludus range create -r detect-evil -n "Detect Evil" --from-blueprint awesome-ludus/detect-evil`.
4. Deploy the range: `ludus range deploy -r detect-evil [--verbose-ansible]`.
5. Follow the blueprint's README for any steps it needs before or after the
   deploy.

## Blueprints

Each blueprint's README holds everything needed to use it, including steps
that depend on roles or templates from other repositories.

| Blueprint | Description | Guide |
| --- | --- | --- |
| `awesome-ludus/detect-evil` | Detection-engineering lab with Active Directory, AD CS ESC1, Splunk, Malcolm, Sysmon and a Linux host with audit logging. | [README](blueprints/detect-evil/README.md) |

## Related sources

*You don't need to add these sources to use awesome-ludus blueprints. Ludus fetches what a blueprint declares when the blueprint is added.*

- [dotknewt/ludus-templates](https://github.com/dotknewt/ludus-templates) *can be added as a standalone templates-only source.*
  - It mounts [dotknewt/ludus-template-files](https://github.com/dotknewt/ludus-template-files), which holds the templates and their READMEs.
- [dotknewt/ludus-roles](https://github.com/dotknewt/ludus-roles) *can be added as a standalone roles-only source.* Its README links each role's guide.

## Development

See [DEVELOPER.md](DEVELOPER.md) to work on this repository.
