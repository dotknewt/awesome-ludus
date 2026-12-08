"""Focused static contracts for the detect-evil range configuration."""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]
RANGE_PATH = Path(__file__).resolve().parents[1] / "range-config.yml"
REQUIREMENTS_PATH = Path(__file__).resolve().parents[1] / "requirements.yml"
ROLE_CONTRACTS_PATH = ROOT / "tests" / "fixtures" / "ludus_role_contracts.yml"


def load_yaml(path):
    return yaml.safe_load(path.read_text())


class DetectEvilRangeStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = load_yaml(RANGE_PATH)
        cls.requirements = load_yaml(REQUIREMENTS_PATH)
        cls.role_contracts = load_yaml(ROLE_CONTRACTS_PATH)
        cls.vms = {vm["vm_name"]: vm for vm in cls.config["ludus"]}

    @staticmethod
    def role_name(assignment):
        return assignment if isinstance(assignment, str) else assignment["name"]

    def test_dependencies_resolve_to_assigned_roles_and_execution_graph_is_acyclic(
        self,
    ):
        edges = {}
        for vm_name, vm in self.vms.items():
            assignments = vm.get("roles", [])
            nodes = [
                (vm_name, self.role_name(assignment)) for assignment in assignments
            ]
            for node in nodes:
                edges.setdefault(node, set())
            for previous, current in zip(nodes, nodes[1:]):
                edges[previous].add(current)

        for vm_name, vm in self.vms.items():
            assignments = vm.get("roles", [])
            names = [self.role_name(assignment) for assignment in assignments]
            for assignment, name in zip(assignments, names):
                for dependency in (
                    assignment.get("depends_on", [])
                    if isinstance(assignment, dict)
                    else []
                ):
                    target = self.vms.get(dependency["vm_name"])
                    self.assertIsNotNone(
                        target,
                        f"{vm_name}/{name} references missing VM {dependency['vm_name']}",
                    )
                    target_roles = [
                        self.role_name(item) for item in target.get("roles", [])
                    ]
                    self.assertIn(
                        dependency["role"],
                        target_roles,
                        f"{vm_name}/{name} references unassigned role {dependency['role']} on {dependency['vm_name']}",
                    )
                    edges[(dependency["vm_name"], dependency["role"])].add(
                        (vm_name, name)
                    )

        visiting, visited = set(), set()

        def visit(node):
            self.assertNotIn(node, visiting, f"role dependency cycle: {node}")
            if node in visited:
                return
            visiting.add(node)
            for successor in edges[node]:
                visit(successor)
            visiting.remove(node)
            visited.add(node)

        for node in edges:
            visit(node)

    def test_new_linux_vm_installs_forwarder_before_logging_and_grants_reader(self):
        vm = self.vms["{{ range_id }}-linux"]
        assignments = vm["roles"]
        self.assertEqual(
            [self.role_name(item) for item in assignments],
            ["dotknewt.ludus_splunk_forwarder", "dotknewt.ludus_logging_linux"],
        )
        server = {
            "vm_name": "{{ range_id }}-splunk",
            "role": "dotknewt.ludus_splunk_server",
        }
        self.assertEqual(assignments[0]["depends_on"], [server])
        self.assertEqual(
            assignments[1]["depends_on"],
            [
                {
                    "vm_name": "{{ range_id }}-linux",
                    "role": "dotknewt.ludus_splunk_forwarder",
                }
            ],
        )
        self.assertEqual(
            vm["role_vars"]["ludus_logging_linux_read_users"], ["splunkfwd"]
        )

    def test_orchestrator_provides_gnome_remote_desktop_contract(self):
        vm = self.vms["{{ range_id }}-orchestrator"]
        self.assertEqual(vm["template"], "ubuntu-26.04-x64-no-desktop-template")
        self.assertEqual(
            [self.role_name(item) for item in vm["roles"]],
            [
                "dotknewt.ludus_splunk_forwarder",
                "dotknewt.ludus_logging_linux",
                "fnndsc.gnome_remote_desktop",
            ],
        )
        self.assertTrue(vm["role_vars"]["gnome_remote_desktop_rdp_username"])
        self.assertTrue(vm["role_vars"]["gnome_remote_desktop_rdp_password"])

        role = next(
            role
            for role in self.requirements["roles"]
            if role["name"] == "fnndsc.gnome_remote_desktop"
        )
        self.assertEqual(
            role["src"],
            "https://github.com/FNNDSC/ansible-gnome-remote-desktop",
        )
        self.assertNotIn("version", role)

    def test_shared_windows_inputs_and_linux_monitors_match_forwarder_contract(self):
        global_vars = self.config["global_role_vars"]
        self.assertEqual(
            global_vars["ludus_splunk_forwarder_inputs"],
            [
                {"name": "WinEventLog://Security"},
                {"name": "WinEventLog://System"},
                {"name": "WinEventLog://Application"},
                {"name": "WinEventLog://Microsoft-Windows-Sysmon/Operational"},
                {"name": "WinEventLog://Microsoft-Windows-PowerShell/Operational"},
            ],
        )
        self.assertEqual(
            self.vms["{{ range_id }}-dc"]["roles"][-1],
            "dotknewt.ludus_splunk_forwarder",
        )
        self.assertEqual(
            self.vms["{{ range_id }}-adcs"]["roles"][1],
            "dotknewt.ludus_splunk_forwarder",
        )
        self.assertEqual(
            self.vms["{{ range_id }}-win11"]["roles"][-1],
            "dotknewt.ludus_splunk_forwarder",
        )
        self.assertEqual(
            global_vars["ludus_splunk_forwarder_monitors"],
            self.role_contracts["ludus_splunk_forwarder"]["linux_monitors"],
        )

    def test_gpo_link_shapes_use_valid_target_and_boolean_flags(self):
        links = self.vms["{{ range_id }}-dc"]["role_vars"]["ludus_logging_gpo_links"]
        self.assertEqual(set(links), {"logging", "enrollment", "defender"})
        for entries in links.values():
            self.assertIsInstance(entries, list)
            self.assertTrue(entries)
            for entry in entries:
                self.assertIsInstance(entry.get("target"), str)
                self.assertTrue(entry["target"])
                self.assertIsInstance(entry.get("enabled"), bool)
                self.assertIsInstance(entry.get("enforced"), bool)
                if "order" in entry:
                    self.assertIs(type(entry["order"]), int)
                    self.assertGreater(entry["order"], 0)


if __name__ == "__main__":
    unittest.main()
