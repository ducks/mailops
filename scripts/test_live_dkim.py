"""Offline mutation and cleanup checks for the opt-in live exercise."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import live_dkim as live


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.zone = "example.org"
        self.original = {"domainName": self.zone, "id": 1, "host": "", "type": "MX"}
        self.rows = {1: self.original}
        self.deletes = []
        self.transport = patch.object(live, "api", side_effect=self.request)
        self.transport.start()
        self.addCleanup(self.transport.stop)

    def request(self, zone, action, **fields):
        self.assertEqual(zone, self.zone)
        if action == "list":
            return {"totalCount": len(self.rows), "records": list(self.rows.values())}
        if action == "create":
            ident = max(self.rows) + 1
            row = {"domainName": zone, "id": ident, **fields["body"]}
            self.rows[ident] = row
            return row
        self.assertEqual(action, "delete")
        self.deletes.append(fields["id"])
        del self.rows[fields["id"]]

    def test_conflicts_and_truncation_stop_before_writes(self):
        for host in ("*", "mailops-lab", "a.MAILOPS-LAB"):
            self.rows[2] = {**self.original, "id": 2, "host": host}
            with self.assertRaisesRegex(RuntimeError, "already exists"):
                live.Lab(self.zone, self.directory)
        truncated = {"totalCount": 2, "records": [self.original]}
        with (
            patch.object(live, "api", return_value=truncated),
            self.assertRaisesRegex(RuntimeError, "Incomplete"),
        ):
            live.Lab(self.zone, self.directory)
        self.rows = {i: {**self.original, "id": i} for i in range(1, 99)}
        with self.assertRaisesRegex(RuntimeError, "Insufficient"):
            live.Lab(self.zone, self.directory)
        self.assertFalse(self.deletes)

    def test_reject_foreign_hosts_and_targets(self):
        lab = live.Lab(self.zone, self.directory)
        with self.assertRaisesRegex(RuntimeError, "owner"):
            lab.create("foreign", "fixture")
        with self.assertRaisesRegex(RuntimeError, "target"):
            lab.create(lab.selector, "foreign.example.org")
        self.assertEqual(self.rows, {1: self.original})

    def test_cleanup_leaves_external_changes_untouched(self):
        lab = live.Lab(self.zone, self.directory)
        old, new = lab.targets
        lab.create(old, "first")
        lab.create(new, "second")
        lab.create(lab.selector, f"{new}.{self.zone}")
        self.rows[2]["answer"] = "external edit"
        with self.assertRaisesRegex(RuntimeError, "Cleanup needs review"):
            lab.cleanup()
        self.assertEqual(self.deletes, [4, 3])
        self.assertEqual(self.rows[2]["answer"], "external edit")
        self.assertEqual(list(json.loads(lab.receipt.read_text())["owned"]), [old])

    def test_lost_delete_reply_is_reconciled_without_retry(self):
        lab = live.Lab(self.zone, self.directory)
        host = lab.targets[0]
        lab.create(host, "first")

        def lost_reply(zone, action, **fields):
            result = self.request(zone, action, **fields)
            if action == "delete":
                raise TimeoutError
            return result

        with patch.object(live, "api", side_effect=lost_reply), self.assertRaises(TimeoutError):
            lab.remove(host)
        lab.cleanup()
        self.assertEqual(self.deletes, [2])
        self.assertEqual(self.rows, {1: self.original})

    def test_lost_create_reply_never_claims_unconfirmed_id(self):
        lab = live.Lab(self.zone, self.directory)
        host = lab.targets[0]

        def lost_reply(zone, action, **fields):
            result = self.request(zone, action, **fields)
            if action == "create":
                raise TimeoutError
            return result

        with patch.object(live, "api", side_effect=lost_reply), self.assertRaises(TimeoutError):
            lab.create(host, "first")
        with self.assertRaisesRegex(RuntimeError, "Zone differs"):
            lab.cleanup()
        self.assertFalse(self.deletes)
        self.assertIn(host, json.loads(lab.receipt.read_text())["pending"])
