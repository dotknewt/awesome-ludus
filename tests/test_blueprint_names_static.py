from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"


class BlueprintNamesStatic(unittest.TestCase):
    def test_tests_do_not_contain_checked_out_blueprint_names(self):
        blueprint_names = {
            path.name
            for path in (ROOT / "blueprints").iterdir()
            if path.is_dir() and not path.name.startswith(".")
        }
        for path in sorted(TESTS.rglob("*")):
            # Stale bytecode of a deleted or edited test is not repository content.
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            content = path.read_bytes()
            for blueprint in sorted(blueprint_names):
                with self.subTest(path=path, blueprint=blueprint):
                    self.assertNotIn(
                        blueprint.encode(),
                        content,
                        f"{path} contains blueprint ID {blueprint}",
                    )
