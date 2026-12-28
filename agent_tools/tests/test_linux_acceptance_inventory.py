"""Keep the behavioral closure consistent with the approved Linux procedure tables."""

import json
import re
import unittest
from collections import Counter
from pathlib import Path

from agent_tools import linux_acceptance_inventory as inventory

ROOT = Path(__file__).resolve().parents[2]


def table(page):
    for line in (ROOT / page).read_text(encoding="utf-8").splitlines():
        if re.match(r"^\| [CODI][0-9]{2} \|", line):
            yield [cell.strip() for cell in line.strip("|").split("|")]


class LinuxBehavioralInventory(unittest.TestCase):
    def test_exact_behavioral_set_and_distribution_assignments(self):
        expected = tuple(
            f"{prefix}{i:02}"
            for prefix, n in (("C", 20), ("O", 17), ("D", 12), ("I", 15))
            for i in range(1, n + 1)
        )
        self.assertEqual(inventory.CASES, expected)
        self.assertEqual(tuple(inventory.PROCEDURES), expected)
        seen = []
        for page in ("linux-acceptance", "linux-owner-document-cases", "linux-install-cases"):
            doc = f"agent_docs/{page}.md"
            for case, category, *_ in table(doc):
                seen.append(case)
                procedure = inventory.PROCEDURES[case]
                self.assertEqual(procedure.specification, doc)
                self.assertTrue(procedure.preconditions)
                self.assertTrue(inventory.requirements(case))
                self.assertEqual(procedure.reboot, case in ("O12", "O13", "O14", "O15", "O16"))
                family = "deb"
                if case.startswith("O"):
                    family = {"U": "deb", "F": "rpm", "A": "arch"}[category.split()[0]]
                if case.startswith("I"):
                    family = {"Ubuntu": "deb", "Fedora": "rpm", "Arch": "arch"}[category.split()[0]]
                self.assertEqual(inventory.family(case), family)
        self.assertEqual(Counter(seen), Counter(expected))
        self.assertEqual(Counter(map(inventory.family, expected)), dict(deb=50, rpm=9, arch=5))

    def test_legacy_linux_requirements_exclude_visual_and_installed_tui(self):
        registry = json.loads((ROOT / "agent_tools/native_acceptance_requirements.json").read_bytes())
        tui, = (item for item in registry["requirements"] if item["requirementId"] == "linux-installed-tui")
        self.assertEqual(tui["platform"], "linux")
        self.assertEqual(tui["requiredScenarios"], [f"T{n:02d}" for n in range(1, 16)])
        applicable = {
            item["requirementId"]: set(item["requiredScenarios"])
            for item in registry["requirements"]
            if (item["platform"] == "linux" and item["requirementId"] not in {"linux-visual", "linux-installed-tui"})
            or item["requirementId"] == "document-persistence-transfer"
        }
        self.assertEqual(set(inventory.REQUIREMENTS), applicable.keys())
        applicable["document-persistence-transfer"].remove("android-48m-heap")
        self.assertEqual(inventory.DOCUMENT_EXCLUSIONS, ("android-48m-heap",))
        for requirement, clauses in applicable.items():
            rows = inventory.required_cases(requirement)
            self.assertEqual(
                rows, tuple(c for c in inventory.CASES if requirement in inventory.requirements(c))
            )
            actual = set()
            for case in rows:
                assigned = inventory.requirements(case)[requirement]
                self.assertIsInstance(assigned, tuple)
                self.assertEqual(len(assigned), len(set(assigned)))
                actual.update(assigned)
            self.assertEqual(actual, clauses, requirement)
        self.assertEqual(
            {case for requirement in applicable for case in inventory.required_cases(requirement)},
            set(inventory.CASES),
        )

    def test_owner_and_document_rows_include_supplemental_and_cross_credit_once(self):
        for case, first, second, *_ in table("agent_docs/linux-owner-document-cases.md"):
            claims = inventory.requirements(case)
            if case.startswith("O"):
                expected = () if second.startswith("supplemental ") else tuple(second.split(", "))
                self.assertEqual(claims[inventory.OWNER], expected, case)
            else:
                self.assertEqual(
                    claims[inventory.DOCUMENT], tuple(first.split(", linux-owner-lifecycle /")[0].split(", "))
                )
                self.assertEqual(claims[inventory.CLI], ("unicode-space-path",))
        self.assertEqual(inventory.requirements("D09")[inventory.OWNER], ("cli-disconnect-long-work",))
        self.assertEqual(
            inventory.required_cases(inventory.OWNER), tuple(f"O{i:02}" for i in range(1, 18)) + ("D09",)
        )
        self.assertEqual(
            inventory.required_cases(inventory.DOCUMENT), tuple(f"D{i:02}" for i in range(1, 13))
        )

    def test_installer_clauses_and_fresh_smoke_are_distinct(self):
        doc = "agent_docs/linux-install-cases.md"
        legend = dict(re.findall(r"^\| ([A-Z]) \| `([a-z-]+)` \|$", (ROOT / doc).read_text(), re.M))
        self.assertEqual(len(legend), 8)
        for case, _, keys, *_ in table(doc):
            claims = inventory.requirements(case)
            self.assertEqual(claims[inventory.INSTALL], tuple(legend[key] for key in keys.split()))
            fresh = case in ("I01", "I05", "I13")
            self.assertEqual(inventory.PROCEDURES[case].installation, "fresh" if fresh else "base")
            self.assertEqual(claims.get(inventory.CLI, ()), ("package-installer",) if fresh else ())

    def test_command_groups_follow_crosswalk(self):
        for n in range(1, 21):
            key = f"C{n:02}"
            clauses = {"packaged-public-cli"}
            if n == 1:
                clauses.add("stdout-stderr-exit")
            if 2 <= n <= 5:
                clauses.add("unicode-space-path")
            if 2 <= n <= 9:
                clauses.add("config-parity")
            if n in (10, 17):
                clauses.add("operation-progress-cancellation")
            if 11 <= n <= 14:
                clauses.add("runtime-owner")
            if 16 <= n <= 18:
                clauses.add("find-best")
            if n in (19, 20):
                clauses.add("ssh-import-routing")
            self.assertEqual(set(inventory.requirements(key)[inventory.CLI]), clauses, key)

    def test_closed_identifiers_and_returned_maps_are_independent(self):
        for case in ("C00", "c01", "D1", "I16", "O18", "S01", "S02", "linux-visual", None, []):
            for lookup in (inventory.family, inventory.requirements):
                with self.assertRaises(ValueError):
                    lookup(case)
        for requirement in ("linux-visual", "android-48m-heap", "final-dev-ci", None):
            with self.assertRaises(ValueError):
                inventory.required_cases(requirement)
        inventory.requirements("O03").clear()
        self.assertIn(inventory.OWNER, inventory.requirements("O03"))


if __name__ == "__main__":
    unittest.main()
