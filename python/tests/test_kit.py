import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import Oracle  # noqa: E402


def load_recover(name):
    path = ROOT / "solutions" / name
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


class KitTests(unittest.TestCase):
    def test_reproduces_shared_browser_fixtures(self):
        fixtures = json.loads((ROOT / "fixtures" / "oracle-fixtures.json").read_text())
        for case in fixtures["cases"]:
            private_scalar = int(case["private_key_hex"], 16)
            first_nonce = int(case["first_nonce_hex"], 16) if case["first_nonce_hex"] else None
            oracle = Oracle(case["policy"], private_scalar, first_nonce)
            self.assertEqual(oracle.challenge(None), case["challenge"])
            observed = [oracle.sign(bytes.fromhex(message)) for message in case["messages_hex"]]
            self.assertEqual(observed, case["signatures"])
            self.assertTrue(all(len(bytes.fromhex(message)) > 64 for message in case["messages_hex"]))

    def test_reuse_solution_recovers_the_key(self):
        recover = load_recover("reuse.py")
        for d, k in ((3, 7), (19, 31), (1234567, 7654321)):
            oracle = Oracle("reuse", d, k)
            self.assertTrue(oracle.check(recover(oracle)))

    def test_counter_solution_recovers_the_key(self):
        recover = load_recover("counter.py")
        for d, k in ((3, 7), (19, 31), (1234567, 7654321)):
            oracle = Oracle("counter", d, k)
            self.assertTrue(oracle.check(recover(oracle)))

    def test_counter_solution_loses_against_rfc6979(self):
        recover = load_recover("counter.py")
        oracle = Oracle("rfc6979", 1234567)
        self.assertFalse(oracle.check(recover(oracle)))

    def test_rules_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "private scalar"):
            Oracle("reuse", 0, 7)
        with self.assertRaisesRegex(ValueError, "first nonce"):
            Oracle("reuse", 3, 0)
        oracle = Oracle("reuse", 3, 7)
        oracle.challenge(None)
        with self.assertRaisesRegex(RuntimeError, "exactly once"):
            oracle.challenge(None)
        for _ in range(4):
            oracle.sign(b"x")
        with self.assertRaisesRegex(RuntimeError, "at most 4"):
            oracle.sign(b"x")
        with self.assertRaisesRegex(TypeError, "exactly 32"):
            oracle.check(b"short")


if __name__ == "__main__":
    unittest.main()
