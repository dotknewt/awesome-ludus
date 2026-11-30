"""Static contracts for active Splunk example callers."""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


def _yaml(path, default=None):
    if not path.is_file():
        return default
    return yaml.safe_load(path.read_text()) or default


class SplunkSharedInputsCallersTests(unittest.TestCase):
    def test_active_callers_use_global_shared_inputs_without_legacy_aliases(self):
        expected = {
            ROOT / "docs/examples/splunk-dev1/range-config.yml": {
                "WinEventLog://Security",
                "WinEventLog://Microsoft-Windows-Sysmon/Operational",
                "WinEventLog://Microsoft-Windows-PowerShell/Operational",
            },
            ROOT / "docs/examples/windows-splunk/range-config.yml": {
                "WinEventLog://Security",
                "WinEventLog://Microsoft-Windows-Sysmon/Operational",
            },
        }
        legacy = {"ludus_splunk_server_indexes", "splunk_server_indexes"}
        for path, expected_windows_inputs in expected.items():
            with self.subTest(path=path):
                config = _yaml(path, {})
                shared = config.get("global_role_vars", {})
                self.assertEqual(shared.get("splunk_version"), "10.6.1.1")
                self.assertEqual(shared.get("splunk_build"), "b2ae2962645c")
                self.assertIs(shared.get("splunk_accept_license"), True)
                self.assertEqual(shared.get("splunk_receiver_port"), 9997)
                self.assertTrue(shared.get("splunk_receiver_ip"))
                windows_vm = next(
                    vm for vm in config.get("ludus", []) if "windows" in vm
                )
                windows_inputs = windows_vm.get("role_vars", {}).get(
                    "splunk_forwarder_inputs", []
                )
                self.assertEqual(
                    {entry.get("name") for entry in windows_inputs},
                    expected_windows_inputs,
                )
                for vm in config.get("ludus", []):
                    role_vars = vm.get("role_vars", {})
                    self.assertFalse(
                        legacy & role_vars.keys(),
                        "unsupported server index inputs remain",
                    )
                    self.assertFalse(
                        any(
                            key.startswith(("ludus_splunk_collector_", "splunk_uf_"))
                            for key in role_vars
                        ),
                        "caller-specific legacy public aliases remain",
                    )
