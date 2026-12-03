# Ludus artifact migration: evaluation draft

> **Status: implementation record.** This records the approved roles-source cutover and
> the remaining publication and live-verification gates. No repository publication,
> target-version compatibility check, or runtime verification is claimed here.

## Recommendation

Retain `awesome-ludus` as the blueprint/source aggregator, distribute reusable
roles through the separate `dotknewt/ludus-roles` source, and distribute
templates through the separately registered templates-only source. Keep only the
nine blueprint-specific `role_*` roles vendored under `ansible/roles/` here.
Declare upstream Galaxy roles and collections in each blueprint's
`requirements.yml`. Since 2026-12-03 (ROLES-002) blueprints also declare the
`ludus-roles` roles they use, with `name` and a git `src`; `version` is optional,
may be any git ref, and is set only to hold a role back. Statements below that
say otherwise are historical.

This keeps standalone role reuse independent from blueprint distribution while
preserving the current source's convenience for blueprint-specific roles. The
source layout also keeps role identity, dependency closure, and independent
versioning explicit.

## Evidence and current inventory

**Pre-split history:** Research in October 2026 reviewed the repository and current official Ludus documentation. Current inventory: **27 role directories** (4 Git submodules and 23 ordinary directories); the existing collection is an additional submodule; **20 template directories**. All 23 ordinary roles have metadata, with mixed authorship/provenance. Metadata does not establish ownership or redistribution rights. The 4 role submodules and the 23 ordinary directories are candidates to assess, not an approved publication list. No `.github` directory was found during evaluation. Inventory and ownership must be rechecked before execution.

After cutover, the source inventory is nine vendored `dotknewt.role_*` roles
under `ansible/roles/`; the reusable roles are supplied by
`dotknewt/ludus-roles`. Blueprint requirements declare upstream roles and
collections, including the ADCS source URL and the collections required by
the roles selected from `ludus-roles`. A role reference is not proof that a
standalone consumer acquires its dependency, so the source README and each
blueprint requirements file remain the dependency contract.

### Confirmed official contracts (not target-version runtime evidence)

- A source has root `source.yml` and documented asset directories such as `templates/<name>/`, `ansible/roles/<name>/`, `ansible/collections/<dir>/`, and `blueprints/<id>/`. Sources can be templates-only. Git-backed sources are recursively cloned; source-local asset directories may be submodules.
- Roles referenced by a blueprint must be in its requirements or supplied as source-local roles. These are alternative paths for the same role identity, not a reason to duplicate the same role in both. Source-local roles are selected/installed through source workflows; merely placing them in a source is not an installation guarantee. Collections have analogous dependency requirements.
- Manual local role installation uses the directory passed to `ludus ansible role add -d`; its directory name determines installed/listed identity. Off-Galaxy role requirements document `name`, `src`, and `version`. Current docs show a tag example but do not establish raw commit-SHA acceptance as role `version`, nor a separate installed-name field.
- A separate templates-only source uses root `source.yml` and `templates/<name>/`. It must be registered separately (unless a deliberate aggregate layout is selected); registering templates does not build them, and blueprints do not implicitly register unrelated sources. Mounting a whole templates source beneath the aggregator's `templates/` risks `templates/templates/<name>/`; nested-source discovery is not established.
- Source `--ref` accepts a commit; docs recommend immutable refs. Source registration and template build are separate actions. Source sync alone does not update already-installed artifacts. See official [Sources](https://docs.ludus.cloud/docs/using-ludus/sources/), [Blueprints](https://docs.ludus.cloud/docs/using-ludus/blueprints/), [Roles](https://docs.ludus.cloud/docs/using-ludus/roles/), [role development](https://docs.ludus.cloud/docs/developers/ansible-roles/), and [Templates](https://docs.ludus.cloud/docs/using-ludus/templates/).

The above reflects current documentation, not a supplied Ludus client/server version. In particular, actual installed identities, raw-SHA requirements behavior, and older-version compatibility remain unverified.

## Approved decisions and remaining gates

1. **One roles-only source.** Reusable roles are published from
   `dotknewt/ludus-roles` under `ansible/roles/<name>/`. The source preserves
   role history, uses AGPL-3.0-or-later metadata, and versions every role with
   `meta/version.yml`.
2. **Aggregator cutover.** `awesome-ludus` keeps only the nine blueprint-specific
   `role_*` roles, also under `ansible/roles/<name>/`. Active range references
   use `dotknewt.<role_name>`, and role-specific requirements declare only
   vendored roles or upstream Galaxy dependencies.
3. **Dependency ownership.** Blueprint `requirements.yml` files declare
   upstream roles and required collections. They do not list roles provided by
   `ludus-roles`; the expected Ludus `UndeclaredDependency` warnings are
   documented in the root README. Collection versions remain unconstrained
   until an installed version is known.
4. **Templates.** Prefer a separate templates-only repository with root `source.yml` and `templates/<name>/`, retaining template names and internal paths initially. Audit relative file references after extraction. Specify separate source registration and template build prerequisites. Do not nest the entire source under `awesome-ludus/templates/` without proving discovery semantics. Assess global name collisions and versioning because existing installed definitions/images may mask changes.
   - Status: see MIG-006 in [migration-todo.md](migration-todo.md). Since 2026-12-03 this source also ships the templates: `templates/` is a submodule of `dotknewt/ludus-template-files`, which `dotknewt/ludus-templates` mounts too. Registration of a source whose whole `templates/` directory is one submodule was confirmed on Ludus 2.3.11.
5. **Release/reproducibility.** Decide repository owner, visibility, names, maintainers, and release/update policy. Establish independent immutable releases and a coordinated mapping of aggregator commit → role submodule commit(s) → collection and dependency pins → templates-source commit. Ensure referenced commits remain available. Tags/display versions alone are not a complete content mapping. Record the chosen minimum supported Ludus version and compatibility evidence.

The roles-source cutover supersedes the earlier submodule proposal. Publication,
target-version compatibility, and live verification remain separate gates.

## Staged rollout and rollback (proposed)

1. **Gate:** settle decisions above, authorize work, establish scope and baseline. No extraction/publication before ownership, identity, license, and secret gates pass.
2. **Prepare:** use disposable clones; extract without rewriting aggregator history; compare resulting role/template content and relative paths; prepare repository metadata, provenance/notices, CI/publishing policy, release tags, contributor submodule instructions, and all URL/path/reference updates. Publish dependencies before commits that point to them.
3. **Pilot:** validate one simple eligible role's standalone and aggregator routes; then migrate dependency-coupled roles with their documented closure. Resolve findings before proceeding.
4. **Templates:** publish and register the separate source; verify definition installation/build separately and record image provenance. Account for existing instance-wide images.
5. **Cut over last:** update aggregator pointers, manifests, documentation, and consumer instructions only after independent artifacts and dependencies are available. Review the complete coordinated release mapping. The local cutover is complete; publication and live source registration remain gated.

Rollback must be layered: restore source/aggregator Git pointers; restore/reinstall role content as appropriate; restore template definitions and built images as appropriate; and separately recover guest state if a deployment mutated it. A Git rollback or source sync alone does not undo installed roles, template images, or guest changes. Cleanup and deployment need explicit authorization.

## Verification boundaries

Proposed static checks: fresh recursive clone; exact submodule/ref and manifest checks; role-root structure and metadata; name/reference/dependency-closure consistency; license/provenance/history/secret review; template layout and relative references; and coordinated release mapping. Static checks do not establish runtime behavior or target-version compatibility.

Any live check is a separate, explicitly authorized phase. Isolated clean-state checks must avoid preinstalled user/global roles and existing instance-wide template images masking missing artifacts; record resolved role identity/content and template build provenance. If authorized, exercise actual role installation/blueprint paths and template registration/build, then representative deployment as approved. Deployment, guest probes, isolation/cleanup, and destructive recovery are not authorized by this draft. No live verification has been performed.

## Repository policy and source notes

Follow [`docs/instructions/ludus-authoring.md`](instructions/ludus-authoring.md): distinguish repository policy from official behavior; reusable roles should be namespaced and independent, have standard structure and `meta/main.yml`, maintain identity/reference consistency, document platform/inputs, and declare dependencies. Preserve upstream attribution; never commit external credentials. Its verification rules require static and live evidence to be reported separately, prohibit simulations/fakes as evidence, and do not grant live authorization. The inventory and findings above derive from the migration evaluation, official-contracts, and risk-review research; they are not approvals. This artifact is bounded documentation synthesis, not implementation authorization.
