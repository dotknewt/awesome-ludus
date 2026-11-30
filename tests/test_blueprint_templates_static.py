#!/usr/bin/env python3
"""Blueprint templates must be provided by the dotknewt/ludus-templates source.

Templates live in a separate Ludus source. Ludus does not enforce that a
blueprint's template exists, so this static check compares every `template:`
value in the blueprints against a pinned list of template names (Packer
`vm_name`) from that source. Regenerate the fixture when the templates source
adds, removes, or renames a template.
"""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "ludus_templates_names.txt"

# Template name -> the exact blueprints allowed to reference it although the
# templates source does not ship it. Pinned per blueprint so that new
# references fail, and fixed blueprints must be removed from the set.
# no-debian-13.5-x64-server was merged into no-debian-13-x64-server before the
# split; the operator will update the blueprint references afterwards.
KNOWN_MISSING = {
    "no-debian-13.5-x64-server-template": {"constructing-defense", "detect-evil"},
}


def provided_templates():
    lines = FIXTURE.read_text().splitlines()
    return {line.strip() for line in lines if line.strip() and not line.startswith("#")}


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


if __name__ == "__main__":
    unittest.main()
