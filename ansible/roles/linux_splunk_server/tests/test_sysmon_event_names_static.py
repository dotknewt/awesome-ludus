"""Static contracts for the role-shipped Sysmon event names Splunk app."""

import configparser
import csv
from pathlib import Path
import unittest

import yaml


ROLE = Path(__file__).resolve().parents[1]
APP = ROLE / "files/apps/ludus_sysmon_event_names"
SWITCH = "splunk_server_sysmon_event_names_enabled"
LOOKUP = "sysmon_event_names"
CSV_NAME = "sysmon_event_names.csv"
FIELDS = ["EventCode", "sysmon_event_name", "sysmon_event_description"]
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
STANZAS = [
    f"WinEventLog:{CHANNEL}",
    f"XmlWinEventLog:{CHANNEL}",
    f"source::WinEventLog:{CHANNEL}",
    f"source::XmlWinEventLog:{CHANNEL}",
]
EXPECTED_IDS = set(range(1, 30)) | {255}


def _conf(path):
    parser = configparser.RawConfigParser(delimiters=("=",), interpolation=None)
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="ascii"))
    return parser


def _yaml(path):
    return yaml.safe_load(path.read_text()) or []


class SysmonEventNamesAppStaticContract(unittest.TestCase):
    def test_app_files_exist(self):
        for relative in (
            "default/app.conf",
            "default/props.conf",
            "default/transforms.conf",
            f"lookups/{CSV_NAME}",
            "metadata/default.meta",
        ):
            self.assertTrue((APP / relative).is_file(), f"missing app file: {relative}")

    def test_lookup_csv_covers_documented_event_ids(self):
        text = (APP / "lookups" / CSV_NAME).read_text(encoding="ascii")
        rows = list(csv.reader(text.splitlines()))
        self.assertEqual(rows[0], FIELDS)
        body = rows[1:]
        self.assertTrue(
            all(len(row) == 3 for row in body), "every row needs three columns"
        )
        ids = [int(row[0]) for row in body]
        self.assertEqual(len(ids), len(set(ids)), "event IDs must be unique")
        self.assertEqual(set(ids), EXPECTED_IDS)
        self.assertTrue(
            all(row[1].strip() and row[2].strip() for row in body),
            "name and description must be nonempty",
        )

    def test_transform_points_at_csv(self):
        transforms = _conf(APP / "default/transforms.conf")
        self.assertEqual(transforms.get(LOOKUP, "filename").strip(), CSV_NAME)

    def test_props_bind_all_four_stanzas(self):
        props = _conf(APP / "default/props.conf")
        self.assertEqual(sorted(props.sections()), sorted(STANZAS))
        for stanza in STANZAS:
            items = dict(props.items(stanza))
            lookups = [
                value for key, value in items.items() if key.startswith("LOOKUP-")
            ]
            extracts = [
                value for key, value in items.items() if key.startswith("EXTRACT-")
            ]
            self.assertEqual(len(lookups), 1, stanza)
            self.assertEqual(len(extracts), 1, stanza)
            words = lookups[0].split()
            self.assertEqual(words[0], LOOKUP, stanza)
            self.assertEqual(words[1], "EventCode", stanza)
            self.assertIn(words[2], {"OUTPUT", "OUTPUTNEW"}, stanza)
            self.assertEqual(words[3:], FIELDS[1:], stanza)
            self.assertIn("<EventID", extracts[0], stanza)
            self.assertIn("(?<EventCode>", extracts[0], stanza)

    def test_metadata_exports_app_objects_globally(self):
        lines = [line.strip() for line in
                 (APP / "metadata/default.meta").read_text(encoding="ascii").splitlines()]
        self.assertIn("[]", lines)
        self.assertIn("export = system", lines)

    def test_default_and_gated_delivery(self):
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        self.assertIs(defaults.get(SWITCH), True)

        main = _yaml(ROLE / "tasks/main.yml")
        imports = [task.get("ansible.builtin.import_tasks") for task in main]
        self.assertIn("sysmon-event-names.yml", imports)

        tasks = _yaml(ROLE / "tasks/sysmon-event-names.yml")
        self.assertTrue(tasks, "delivery task file must not be empty")
        for task in tasks:
            self.assertIn(SWITCH, str(task.get("when", "")), task.get("name"))
        copies = [task for task in tasks if "ansible.builtin.copy" in task]
        self.assertEqual(len(copies), 1)
        copy = copies[0]["ansible.builtin.copy"]
        self.assertEqual(copy["src"], "apps/ludus_sysmon_event_names")
        self.assertEqual(copy["dest"], "{{ splunk_server_home }}/etc/apps/")
        self.assertEqual(copies[0].get("notify"), "Restart Splunk")
        self.assertTrue((ROLE / "files" / copy["src"]).is_dir())

    def test_readme_documents_switch_and_fields(self):
        readme = (ROLE / "README.md").read_text()
        for needle in (SWITCH, "sysmon_event_name", "sysmon_event_description"):
            self.assertIn(needle, readme)


if __name__ == "__main__":
    unittest.main()
