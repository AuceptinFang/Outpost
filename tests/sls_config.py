"""Test SLS configuration against an in-memory API, without cloud access."""

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sls_audit as sls


class LogstoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(sls, "ROOT", self.root))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.name = "outpost-audit"
        self.path = "/logstores/" + self.name
        self.store = {
            "logstoreName": self.name,
            "ttl": 90,
            "shardCount": 3,
            "autoSplit": True,
            "maxSplitShard": 8,
            "encrypt_conf": {"enable": True},
        }
        self.data = {
            self.path: self.store,
            self.path + "/index": {"line": {"auto_key_detect": True}, "scan_index": True},
            self.path + "/meteringmode": {"meteringMode": "ChargeByDataIngest"},
        }
        self.writes = []

    def api(self, action, method, path, body=None):
        if method == "GET":
            return copy.deepcopy(self.data.get(path))
        self.writes.append(action)
        if action == "CreateLogStore":
            self.assertEqual((method, path), ("POST", "/logstores"))
            self.data[self.path] = body
            self.data[self.path + "/meteringmode"] = sls.BILLING
        elif action == "UpdateLogStore":
            self.assertNotIn("shardCount", body)
            self.data[path].update(body)
        else:
            self.assertEqual(method, "PUT" if path in self.data else "POST")
            self.data[path] = body

    def test_preview_then_update_then_noop(self):
        sls.configure(self.api, self.name, None, False)
        self.assertEqual(self.writes, [])
        original = copy.deepcopy(self.store)
        sls.configure(self.api, self.name, 30, True)
        self.assertEqual(
            self.writes, ["UpdateLogStore", "UpdateIndex", "UpdateLogStoreMeteringMode"]
        )
        self.assertEqual(self.store, {**original, "hot_ttl": 7})
        (backup,) = (self.root / "target").glob("*.json")
        self.assertEqual(json.loads(backup.read_text())["store"], original)
        index = self.data[self.path + "/index"]
        self.assertNotIn("line", index)
        self.assertFalse(index["scan_index"])
        self.assertEqual(set(index["keys"]), {"event", "action", "user_id", "dest_ip"})
        self.writes.clear()
        sls.configure(self.api, self.name, None, True)
        self.assertFalse(self.writes)

    def test_new_store_requires_explicit_retention(self):
        self.data.clear()
        with self.assertRaises(RuntimeError):
            sls.configure(self.api, self.name, None, True)
        self.assertFalse(self.writes)
        sls.configure(self.api, self.name, 30, True)
        self.assertEqual(self.writes, ["CreateLogStore", "CreateIndex"])
        store = self.data[self.path]
        self.assertEqual((store["ttl"], store["hot_ttl"], store["shardCount"]), (30, 7, 1))
        self.assertNotIn("hot_ttl", sls.plan(self.name, None, 3)[0][3])

    def test_preserves_tiers_and_creates_missing_index(self):
        self.store.update(ttl=3650, hot_ttl=30, infrequentAccessTTL=60)
        del self.data[self.path + "/index"]
        sls.configure(self.api, self.name, None, True)
        self.assertNotIn("UpdateLogStore", self.writes)
        self.assertIn("CreateIndex", self.writes)

    def test_rejects_incomplete_or_changed_state(self):
        self.data[self.path + "/meteringmode"] = {}
        with self.assertRaises(RuntimeError):
            sls.configure(self.api, self.name, None, True)
        self.data[self.path + "/meteringmode"] = sls.BILLING

        def concurrent_change(*args):
            if args[0] == "GetLogStore":
                self.store["ttl"] += 1
            return self.api(*args)

        with self.assertRaisesRegex(RuntimeError, "changed"):
            sls.configure(concurrent_change, self.name, None, True)
        self.assertFalse(self.writes)

    def test_detects_unapplied_index(self):
        def ignore_index(*args):
            if args[0] != "UpdateIndex":
                return self.api(*args)

        with self.assertRaisesRegex(RuntimeError, "Read-back"):
            sls.configure(ignore_index, self.name, None, True)


if __name__ == "__main__":
    unittest.main()
