import unittest

import yaml

from rolelib import ROOT, galaxy_info, role_dirs


def _walk_yaml(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_yaml(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_yaml(value)


def _role_include_names(node):
    for mapping in _walk_yaml(node):
        for key, value in mapping.items():
            if not isinstance(key, str) or not (
                key == "include_role"
                or key == "import_role"
                or key.endswith(".include_role")
                or key.endswith(".import_role")
            ):
                continue
            if isinstance(value, dict):
                name = value.get("name")
            else:
                name = value
            if isinstance(name, str):
                yield name


def _fixture_role_names():
    fixture = (
        yaml.safe_load((ROOT / "tests" / "fixtures" / "ludus_roles.yml").read_text())
        or {}
    )
    return {
        name.split(".", 1)[1]
        for name in fixture
        if isinstance(name, str) and name.startswith("dotknewt.")
    }


class RoleMetadataStaticTests(unittest.TestCase):
    def test_directory_matches_role_name(self):
        for role in role_dirs():
            with self.subTest(role=role.name):
                self.assertEqual(galaxy_info(role)["role_name"], role.name)

    def test_author_and_license(self):
        for role in role_dirs():
            with self.subTest(role=role.name):
                info = galaxy_info(role)
                self.assertEqual(info["author"], "dotknewt")
                self.assertEqual(info["license"], "AGPL-3.0-or-later")

    def test_no_per_role_license_file(self):
        for role in role_dirs():
            with self.subTest(role=role.name):
                self.assertEqual(list(role.glob("LICENSE*")), [])

    def test_root_license_is_agpl(self):
        license_path = ROOT / "LICENSE"
        self.assertTrue(license_path.is_file())
        license_text = license_path.read_text(encoding="utf-8")
        self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", license_text)
        self.assertIn("Version 3", license_text)

    def test_internal_role_refs_are_prefixed(self):
        role_names = {role.name for role in role_dirs()} | _fixture_role_names()
        for role in role_dirs():
            meta = yaml.safe_load((role / "meta" / "main.yml").read_text())
            dependencies = meta.get("dependencies", [])
            for dependency in dependencies:
                name = dependency if isinstance(dependency, str) else dependency["role"]
                with self.subTest(role=role.name, reference=name):
                    if name.split(".", 1)[-1] in role_names:
                        self.assertTrue(name.startswith("dotknewt."), name)
            for task_file in sorted(role.glob("tasks/**/*.yml")) + sorted(
                role.glob("tasks/**/*.yaml")
            ):
                documents = list(yaml.safe_load_all(task_file.read_text()))
                for document in documents:
                    for name in _role_include_names(document):
                        with self.subTest(
                            role=role.name, file=task_file, reference=name
                        ):
                            if name.split(".", 1)[-1] in role_names:
                                self.assertTrue(name.startswith("dotknewt."), name)


if __name__ == "__main__":
    unittest.main()
