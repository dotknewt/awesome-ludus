#!/usr/bin/env python3
"""Static consistency checks for blueprint role sources and dependencies."""

from pathlib import Path
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "ludus_roles.yml"


def fixture_roles():
    return yaml.safe_load(FIXTURE.read_text()) or {}


def blueprint_role_refs(data):
    refs = []
    for vm in data.get("ludus", []):
        for item in vm.get("roles", []) or []:
            if isinstance(item, str):
                refs.append(item)
                continue
            if not isinstance(item, dict):
                refs.append(None)
                continue
            refs.append(item.get("name") if isinstance(item.get("name"), str) else None)
            for dependency in item.get("depends_on", []) or []:
                if isinstance(dependency, dict):
                    refs.append(
                        dependency.get("role")
                        if isinstance(dependency.get("role"), str)
                        else None
                    )
                else:
                    refs.append(None)
    return refs


def blueprints():
    result = {}
    for config in sorted(ROOT.glob("blueprints/*/range-config.yml")):
        data = yaml.safe_load(config.read_text()) or {}
        result[config.parent.name] = (data, blueprint_role_refs(data))
    return result


def requirements(blueprint):
    path = ROOT / "blueprints" / blueprint / "requirements.yml"
    data = yaml.safe_load(path.read_text()) if path.exists() else {}
    data = data or {}
    roles = set()
    for item in data.get("roles", []) or []:
        if isinstance(item, str):
            roles.add(item)
        elif isinstance(item, dict):
            for key in ("name", "src"):
                if isinstance(item.get(key), str):
                    roles.add(item[key])
    collections = {
        item.get("name")
        for item in data.get("collections", []) or []
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }
    return roles, collections


def role_entries(blueprint):
    path = Path(blueprint) / "requirements.yml"
    data = (yaml.safe_load(path.read_text()) if path.exists() else {}) or {}
    return [item for item in data.get("roles", []) or [] if isinstance(item, dict)]


def role_entry_problems(blueprint, item):
    problems = []
    if not isinstance(item, dict):
        return problems
    name = item.get("name")
    src = item.get("src")
    dotknewt_entry = (isinstance(name, str) and name.startswith("dotknewt.")) or (
        isinstance(src, str) and src.startswith("https://github.com/dotknewt/")
    )
    if not dotknewt_entry:
        return problems
    if not isinstance(name, str) or not name.startswith("dotknewt."):
        problems.append(f"blueprint {blueprint} has an invalid dotknewt role name")
    if "src" in item and (not isinstance(src, str) or not src):
        problems.append(
            f"blueprint {blueprint} role entry {name}: "
            "src, when set, must be the role's repository URL"
        )
    if not set(item) <= {"name", "src", "version"}:
        problems.append(f"blueprint {blueprint} has unsupported keys for {name}")
    if "version" in item and (
        not isinstance(item["version"], str) or not item["version"]
    ):
        problems.append(
            f"blueprint {blueprint} role entry {name}: "
            "version, when set, must be a non-empty git ref"
        )
    return problems


def blueprint_role_scan(blueprint_dir, fixture):
    blueprint = Path(blueprint_dir).name
    problems = []
    entries_by_name = {}
    for item in role_entries(blueprint_dir):
        problems.extend(role_entry_problems(blueprint, item))
        name = item.get("name")
        if isinstance(name, str) and name in fixture:
            entries_by_name[name] = item
    return problems, entries_by_name


def vendored_roles():
    result = set()
    for metadata_path in sorted((ROOT / "ansible" / "roles").glob("*/meta/main.yml")):
        metadata = yaml.safe_load(metadata_path.read_text()) or {}
        galaxy_info = metadata.get("galaxy_info") or {}
        author = galaxy_info.get("author")
        role_name = galaxy_info.get("role_name")
        if not isinstance(author, str) or not author:
            raise AssertionError(f"{metadata_path} has no galaxy_info.author")
        if not isinstance(role_name, str) or not role_name:
            raise AssertionError(f"{metadata_path} has no galaxy_info.role_name")
        result.add(f"{author}.{role_name}")
    return result


class BlueprintRolesStatic(unittest.TestCase):
    def test_blueprints_and_fixture_are_nonempty(self):
        source_blueprints = blueprints()
        self.assertTrue(source_blueprints, "no blueprints/*/range-config.yml found")
        self.assertTrue(fixture_roles(), "ludus role fixture is empty")
        for blueprint, (_, refs) in source_blueprints.items():
            with self.subTest(blueprint=blueprint):
                self.assertTrue(
                    refs,
                    f"blueprint {blueprint} has no role references",
                )

    def test_blueprint_role_refs_extracts_supported_shapes(self):
        data = {
            "ludus": [
                {
                    "roles": [
                        "dotknewt.from_string",
                        {
                            "name": "dotknewt.from_mapping",
                            "depends_on": [
                                {
                                    "vm_name": "other",
                                    "role": "example.collection.role",
                                }
                            ],
                        },
                        {"depends_on": []},
                        17,
                    ]
                }
            ]
        }
        self.assertEqual(
            blueprint_role_refs(data),
            [
                "dotknewt.from_string",
                "dotknewt.from_mapping",
                "example.collection.role",
                None,
                None,
            ],
        )

    def test_dotknewt_refs_are_provided(self):
        provided = set(fixture_roles()) | vendored_roles()
        for blueprint, (_, refs) in blueprints().items():
            for ref in sorted(
                {
                    ref
                    for ref in refs
                    if isinstance(ref, str) and ref.startswith("dotknewt.")
                }
            ):
                with self.subTest(blueprint=blueprint, role=ref):
                    self.assertIn(
                        ref,
                        provided,
                        f"blueprint {blueprint} uses {ref}, which is not provided",
                    )

    def test_vendored_refs_declared(self):
        vendored = vendored_roles()
        for blueprint, (_, refs) in blueprints().items():
            declared_roles, _ = requirements(blueprint)
            for ref in sorted(
                set(refs) & {ref for ref in vendored if ref.startswith("dotknewt.")}
            ):
                with self.subTest(blueprint=blueprint, role=ref):
                    self.assertIn(
                        ref,
                        declared_roles,
                        f"blueprint {blueprint} references vendored role {ref} "
                        "without declaring it in requirements.yml",
                    )

    def test_ludus_roles_declared_with_optional_version(self):
        fixture = set(fixture_roles())
        for blueprint, (_, refs) in blueprints().items():
            problems, entries_by_name = blueprint_role_scan(
                ROOT / "blueprints" / blueprint,
                fixture,
            )
            for ref in sorted(set(refs) & fixture):
                with self.subTest(blueprint=blueprint, role=ref):
                    self.assertIn(
                        ref,
                        entries_by_name,
                        f"blueprint {blueprint} uses ludus-roles role {ref} "
                        "without declaring it in requirements.yml",
                    )
            for problem in problems:
                self.fail(problem)
            for name, item in sorted(entries_by_name.items()):
                if name not in fixture or "src" not in item:
                    continue
                with self.subTest(blueprint=blueprint, declared=name):
                    self.assertEqual(
                        item["src"],
                        "https://github.com/dotknewt/" + name.split(".", 1)[1],
                    )

    def test_role_entry_problems_rejects_empty_version(self):
        problems = role_entry_problems(
            "example-blueprint",
            {
                "name": "dotknewt.example",
                "src": "https://github.com/dotknewt/example",
                "version": "",
            },
        )
        self.assertIn(
            "blueprint example-blueprint role entry dotknewt.example: "
            "version, when set, must be a non-empty git ref",
            problems,
        )

    def test_role_entry_problems_accepts_missing_version(self):
        self.assertEqual(
            role_entry_problems(
                "example-blueprint",
                {
                    "name": "dotknewt.example",
                    "src": "https://github.com/dotknewt/example",
                },
            ),
            [],
        )

    def test_role_entry_problems_accepts_galaxy_entry_without_src(self):
        self.assertEqual(
            role_entry_problems("example-blueprint", {"name": "dotknewt.example"}),
            [],
        )

    def test_role_entry_problems_rejects_empty_src(self):
        self.assertIn(
            "blueprint example-blueprint role entry dotknewt.example: "
            "src, when set, must be the role's repository URL",
            role_entry_problems(
                "example-blueprint",
                {"name": "dotknewt.example", "src": ""},
            ),
        )

    def test_blueprint_scan_rejects_non_fixture_empty_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            blueprint_dir = Path(temporary)
            (blueprint_dir / "requirements.yml").write_text(
                "roles:\n"
                "  - name: dotknewt.not_in_fixture\n"
                "    src: https://github.com/dotknewt/not_in_fixture\n"
                '    version: ""\n'
            )
            problems, _ = blueprint_role_scan(
                blueprint_dir,
                set(fixture_roles()),
            )
            self.assertIn(
                f"blueprint {blueprint_dir.name} role entry "
                "dotknewt.not_in_fixture: "
                "version, when set, must be a non-empty git ref",
                problems,
            )

    def test_ludus_roles_not_vendored_here(self):
        overlap = set(fixture_roles()) & vendored_roles()
        self.assertFalse(
            overlap,
            "ludus-roles identities are also vendored in awesome-ludus: "
            + ", ".join(sorted(overlap)),
        )

    def test_other_refs_declared(self):
        for blueprint, (_, refs) in blueprints().items():
            declared_roles, declared_collections = requirements(blueprint)
            for ref in sorted(
                {
                    ref
                    for ref in refs
                    if isinstance(ref, str) and not ref.startswith("dotknewt.")
                }
            ):
                parts = ref.split(".")
                with self.subTest(blueprint=blueprint, role=ref):
                    if len(parts) == 2:
                        self.assertIn(
                            ref,
                            declared_roles,
                            f"blueprint {blueprint} uses undeclared role {ref}",
                        )
                    elif len(parts) == 3:
                        self.assertIn(
                            ".".join(parts[:2]),
                            declared_collections,
                            f"blueprint {blueprint} uses role {ref} without "
                            f"declaring collection {'.'.join(parts[:2])}",
                        )
                    else:
                        self.fail(
                            f"blueprint {blueprint} has unsupported role reference "
                            f"{ref!r}"
                        )

    def test_collections_for_ludus_roles_declared(self):
        fixture = fixture_roles()
        for blueprint, (_, refs) in blueprints().items():
            _, declared_collections = requirements(blueprint)
            used = sorted(set(refs) & set(fixture))
            required = (
                set().union(*(set(fixture[ref]) for ref in used)) if used else set()
            )
            for collection in sorted(required - declared_collections):
                with self.subTest(blueprint=blueprint, collection=collection):
                    self.fail(
                        f"blueprint {blueprint} uses ludus-roles {used} but does not "
                        f"declare collection {collection}"
                    )

    def test_no_bare_role_refs(self):
        for blueprint, (_, refs) in blueprints().items():
            for ref in refs:
                with self.subTest(blueprint=blueprint, role=ref):
                    if not isinstance(ref, str):
                        self.fail(
                            f"blueprint {blueprint} has non-string role reference "
                            f"{ref!r}"
                        )
                    parts = ref.split(".")
                    self.assertGreaterEqual(
                        len(parts),
                        2,
                        f"blueprint {blueprint} has bare role reference {ref!r}",
                    )
                    self.assertTrue(
                        all(parts),
                        f"blueprint {blueprint} has role reference with an empty namespace: {ref!r}",
                    )


if __name__ == "__main__":
    unittest.main()
