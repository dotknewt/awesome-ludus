#!/usr/bin/env python3
"""Blueprint templates must be shipped by this source's templates/ submodule.

The Packer templates are mounted at `templates/` from
dotknewt/ludus-template-files. Ludus does not enforce that a blueprint's
template exists, so this static check compares every `template:` value in the
blueprints against the template names (Packer `vm_name`) found there.
"""

from pathlib import Path
import re
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates"
VM_NAME = re.compile(
    r'variable\s+"vm_name"\s*\{[^}]*?default\s*=\s*"([^"]+)"', re.DOTALL
)

# Template name -> the exact blueprints allowed to reference it although this
# source does not ship it. Pinned per blueprint so that new references fail,
# and fixed blueprints must be removed from the set.
KNOWN_MISSING = {}


def validate_known_missing_blueprints(known_missing, blueprints):
    existing = set(blueprints)
    referenced = {
        blueprint for allowed in known_missing.values() for blueprint in allowed
    }
    unknown = sorted(referenced - existing)
    if unknown:
        raise AssertionError(
            "KNOWN_MISSING names blueprint(s) that do not exist: " + ", ".join(unknown)
        )


def provided_templates():
    directories = (
        sorted(
            path
            for path in TEMPLATES.iterdir()
            if path.is_dir() and not path.name.startswith(".")
        )
        if TEMPLATES.is_dir()
        else []
    )
    if not directories:
        raise AssertionError(
            f"{TEMPLATES} has no template directories; run "
            "`git submodule update --init` in this checkout"
        )
    names = set()
    for directory in directories:
        found = [
            match.group(1)
            for config in sorted(directory.glob("*.pkr.hcl"))
            for match in VM_NAME.finditer(config.read_text())
        ]
        if not found:
            raise AssertionError(
                f"template directory {directory.name} has no *.pkr.hcl with a "
                "vm_name default"
            )
        names.update(found)
    return names


def template_values(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "template" and isinstance(value, str):
                yield value
            else:
                yield from template_values(value)
    elif isinstance(node, list):
        for item in node:
            yield from template_values(item)


def blueprint_templates():
    result = {}
    for config in sorted(ROOT.glob("blueprints/*/range-config.yml")):
        data = yaml.safe_load(config.read_text())
        result[config.parent.name] = set(template_values(data))
    return result


class BlueprintTemplatesStatic(unittest.TestCase):
    def test_blueprint_templates_are_provided(self):
        provided = provided_templates()
        blueprints = blueprint_templates()
        self.assertTrue(blueprints, "no blueprints/*/range-config.yml found")
        for blueprint, templates in blueprints.items():
            for name in sorted(templates):
                with self.subTest(blueprint=blueprint, template=name):
                    self.assertTrue(
                        name in provided or blueprint in KNOWN_MISSING.get(name, set()),
                        f"blueprint {blueprint} uses template {name}, "
                        f"which dotknewt/ludus-templates does not provide",
                    )

    def test_known_missing_is_still_missing(self):
        provided = provided_templates()
        blueprints = blueprint_templates()
        validate_known_missing_blueprints(KNOWN_MISSING, blueprints)
        for name, allowed in sorted(KNOWN_MISSING.items()):
            with self.subTest(template=name):
                self.assertNotIn(
                    name,
                    provided,
                    f"{name} is now provided; remove it from KNOWN_MISSING",
                )
                referencing = {bp for bp, names in blueprints.items() if name in names}
                self.assertEqual(
                    referencing,
                    allowed,
                    f"blueprints referencing {name} differ from KNOWN_MISSING; update the allowlist",
                )

    def test_known_missing_rejects_unknown_blueprint(self):
        with self.assertRaisesRegex(
            AssertionError,
            r"KNOWN_MISSING names blueprint\(s\) that do not exist: ghost-blueprint",
        ):
            validate_known_missing_blueprints(
                {"missing-template": {"ghost-blueprint"}},
                {"actual-blueprint": set()},
            )


if __name__ == "__main__":
    unittest.main()
