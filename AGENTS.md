# Ludus repository

## Security

Ludus is an isolated lab environment for research, development and testing; Insecure configurations are *by design*.
- Disabling/Deactivating/Inactive Defender

## Agent setup

When the `ludus-mcp` tools or the Ludus skills (`range-config`, `ludus-cli`, `environment-guide`, troubleshooting) are missing from your session, follow [docs/instructions/agent-setup.md](docs/instructions/agent-setup.md).

## Ludus skill documentation accuracy

When reviewing, adding, or creating Ludus skills, follow [the official documentation verification instructions](docs/instructions/ludus-skill-documentation.md). Verify factual guidance against current official Ludus documentation before completing the work.

## Ludus artifact authoring and review

When authoring or reviewing Ludus sources, blueprints, range configs, or roles, follow the mandatory [Ludus authoring policy](docs/instructions/ludus-authoring.md). It distinguishes repository policy from official behavior and defines verification and evidence requirements.

Packer templates are mounted at `templates/` as a git submodule of [dotknewt/ludus-template-files](https://github.com/dotknewt/ludus-template-files). If `templates/` is empty, run `git submodule update --init`. Before adding, changing, renaming or removing a template, read [templates/AGENTS.md](templates/AGENTS.md) and follow its steps: the edit is committed in that repository, then the pointer is bumped here and in `~/Projects/repos/ludus-templates`. A diff of this repository must never contain template files, only the `templates` pointer.
Reusable roles live in the separate roles-only source `~/Projects/repos/ludus-roles` ([dotknewt/ludus-roles](https://github.com/dotknewt/ludus-roles)); blueprint-specific roles stay in `ansible/roles/`.

For static Ansible checks (`ansible-playbook --syntax-check`, `ansible-lint`, `yamllint`), use the `ansible-validation` skill and its bundled validator. Its inventory must cover every in-scope target and report unresolved paths or harnesses as coverage errors. A missing executable remains an unverified warning, not a pass.

## Live deployment debugging and retries

- For live Ludus deployment debugging or retries, read and follow [`docs/instructions/live-debugging.md`](docs/instructions/live-debugging.md).

## Router state and recovery

- For work managed by a session router, read the active session's router head once on entry or recovery, then use the cached result. A repeated reminder alone is not evidence of a state change.
- Refresh only after a known external update, a restart, or an observed contradiction. After your own successful patch, use the resulting state without a verification reread.
- If an identical read returns unchanged content, take the next substantive action or await the completion hook; stop the read loop.
- After a restart, reconcile existing child IDs and saved results before resuming unfinished work. Reuse completed evidence; preserve interrupted edits and resume the original session.
- Keep recovery state concise and durable: current phase, exact next action,
  blockers, active child/monitor IDs and terminal state, and whether the latest
  cycle's authorization was consumed. Keep historical entries in the ledger,
  not the router head; update terminal closure once observed. Persist
  non-sensitive, repository-permitted evidence manifests (commands, exits,
  hashes, artifact locations) in an ignored durable workspace, not only `/tmp`.
  Never commit external credentials or raw private configuration. If evidence
  is lost, mark it unavailable; do not recreate claims.

## Behavioral verification

- Before parallel role implementation, check shared input/output shapes, ownership, and failure semantics against the project's approved contracts. Resolve incompatible interfaces before dispatch.
- For Ludus roles, follow the static-and-live-only verification policy in `docs/instructions/ludus-authoring.md`; simulations and stateful fakes are not verification evidence.
- When authorized, exercise the actual role entrypoint for fresh installation, convergence, and relevant failure paths. For cleanup and credential lifecycles, verify failures before and after mutation and the resulting service state, credential disposition, authoritative markers, and preservation of unrelated resources.
- Verify sanitization using representative canary-bearing events through production processing. Rendered configuration alone does not prove sanitized output.
- When the operator reports a deploy failure with host output, record that output's relevant state in the plan as the expected state before changing the role, then desk-check the changed condition against it. Report that check as static evidence; the fix stays unverified on a live range until a deploy runs.
- Report separately what static and live verification was executed, what evidence was reused, and what remains unverified. Static evidence does not establish selected-version compatibility or deployment readiness.
- Reuse validation only while the reviewed artifact and relevant dependencies remain unchanged. Record a scoped diff and exact evidence provenance for each re-review.
- Batch scoped checks under one owner; reuse evidence only with valid hash,
  environment, and dependency scope. The controller centrally finalizes report
  status; do not spawn docs-only report-correction rounds or retest unchanged
  files. Real code fixes still receive proportionate review.
- Live deployment, guest probes, and destructive cleanup require their own authorization; verification gaps do not authorize those actions.
