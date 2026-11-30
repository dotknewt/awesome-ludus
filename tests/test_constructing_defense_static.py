"""Blueprint-side contracts for the constructing-defense blueprint."""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT = ROOT / "blueprints" / "constructing-defense"


class ConstructingDefenseStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = yaml.safe_load(
            (BLUEPRINT / "range-config.yml").read_text(encoding="utf-8")
        )
        cls.vms = {vm["vm_name"]: vm for vm in cls.config["ludus"]}

    # This blueprint-side contract failed at baseline ed3495b.
    @unittest.expectedFailure
    def test_constructing_defense_configures_bridge_before_malcolm(self):
        pcap = self.vms["pcap"]
        self.assertEqual(
            pcap["roles"],
            ["dotknewt.ludus_bridge_promisq", "dotknewt.ludus_install_malcolm"],
        )
        self.assertNotIn(
            "ludus_configure_bridge_promiscuous",
            pcap.get("role_vars", {}),
        )
        self.assertNotIn(
            "ludus_configure_bridge_ageing_time",
            pcap.get("role_vars", {}),
        )

    def test_constructing_defense_documents_automatic_persistent_bridge_setup(self):
        readme = (BLUEPRINT / "README.md").read_text(encoding="utf-8")
        manual_script = (
            BLUEPRINT / "manual-scripts" / "enable-promisquous-mode.sh"
        ).read_text(encoding="utf-8")

        self.assertIn("vmbr{{ 1000 + range_second_octet }}", readme)
        self.assertIn("interface-up hook", readme)
        self.assertIn("retirement procedure", readme)
        self.assertIn(
            "ludus_configure_bridge now automates these settings", manual_script
        )
        self.assertIn("brctl setageing vmbr1002 0", manual_script)
        self.assertIn("ip link set vmbr1002 promisc on", manual_script)

    def test_blueprint_supplies_explicit_pcap_lab_inputs_and_collections(self):
        pcap = self.vms["pcap"]
        self.assertEqual(
            pcap["role_vars"],
            {
                "ludus_install_malcolm_admin_username": "condef",
                "ludus_install_malcolm_admin_password": "Temp1234!!",
                "ludus_install_malcolm_capture_enabled": True,
            },
        )
        requirements = yaml.safe_load(
            (BLUEPRINT / "requirements.yml").read_text(encoding="utf-8")
        )
        collections = {item["name"] for item in requirements["collections"]}
        self.assertEqual(
            collections,
            {
                "ansible.posix",
                "ansible.windows",
                "community.crypto",
                "community.windows",
            },
        )
