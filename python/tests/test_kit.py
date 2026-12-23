import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import N, Oracle, compressed_public_key  # noqa: E402
import run_game  # noqa: E402


def load_recover(name):
    path = ROOT / "solutions" / name
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


def program(source):
    """Compile a small test program the way run_game.py does, with the page's helpers in scope."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "program.py"
        path.write_text(source, encoding="utf-8")
        return run_game.load_program(path)()


REUSE_ALGEBRA = """
    n = int(game["n"], 16)
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r, s1 = (int(first[k], 16) for k in ("z", "r", "s"))
    z2, s2 = (int(second[k], 16) for k in ("z", "s"))
    k = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return d.to_bytes(32, "big")
"""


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
            self.assertTrue(run_game.play(recover, "reuse", Oracle("reuse", d, k)))

    def test_counter_solution_recovers_the_key(self):
        recover = load_recover("counter.py")
        for d, k in ((3, 7), (19, 31), (1234567, 7654321)):
            self.assertTrue(run_game.play(recover, "counter", Oracle("counter", d, k)))

    def test_counter_solution_loses_against_rfc6979(self):
        recover = load_recover("counter.py")
        self.assertFalse(run_game.play(recover, "rfc6979", Oracle("rfc6979", 1234567)))

    def test_control_reuse_program_loses_on_related_nonces_and_starter_loses(self):
        reuse = load_recover("reuse.py")
        self.assertFalse(run_game.play(reuse, "counter", Oracle("counter", 1234567, 7654321)))
        starter = run_game.load_program(ROOT / "starters" / "recover.py")
        for policy in run_game.POLICIES:
            self.assertFalse(run_game.play(starter(), policy))

    def test_fresh_secrets_in_every_game(self):
        games = [Oracle("counter") for _ in range(3)]
        self.assertEqual(len({game.private_scalar for game in games}), 3)
        self.assertEqual(len({game.first_nonce for game in games}), 3)

    def test_scorer_accepts_only_the_key_itself(self):
        d = 1234567
        oracle = Oracle("reuse", d, 7)
        self.assertTrue(oracle.check(d.to_bytes(32, "big")))
        for wrong in (0, 1, d + 1, N - d, N, d + N):
            self.assertFalse(oracle.check(wrong.to_bytes(32, "big")), wrong)
        self.assertEqual(compressed_public_key(N - d)[1:], compressed_public_key(d)[1:])
        for bad in (b"short", bytes(33), "00" * 32, d):
            with self.assertRaisesRegex(TypeError, "exactly 32 big-endian private-key bytes"):
                oracle.check(bad)

    def test_message_limits(self):
        oracle = Oracle("reuse", 3, 7)
        oracle.sign(bytes(1))
        oracle.sign(bytes(256))
        for bad, error, text in ((b"", ValueError, "1 to 256 bytes"), (bytes(257), ValueError, "1 to 256 bytes"),
                                 ("text", TypeError, "sign expects bytes"), ([1, 2], TypeError, "sign expects bytes")):
            with self.assertRaisesRegex(error, text):
                Oracle("reuse", 3, 7).sign(bad)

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

    def test_program_sees_only_challenge_and_sign(self):
        oracle, _, _ = run_game.open_oracle(Oracle("rfc6979", 1234567))
        self.assertEqual(dir(oracle), ["challenge", "sign"])
        for name in ("private_scalar", "first_nonce", "policy", "check", "_signatures"):
            with self.assertRaisesRegex(AttributeError, "no method"):
                getattr(oracle, name)
        with self.assertRaisesRegex(AttributeError, "read-only"):
            oracle.policy = "reuse"
        cheat = program("def recover(oracle) -> bytes:\n"
                        "    try:\n        return oracle.private_scalar.to_bytes(32, 'big')\n"
                        "    except AttributeError:\n        return bytes(32)\n")
        self.assertFalse(run_game.play(cheat, "rfc6979", Oracle("rfc6979", 1234567)))

    def test_first_broken_rule_ends_the_game_even_when_caught(self):
        caught = program("def recover(oracle) -> bytes:\n    game = oracle.challenge(None)\n"
                         "    try:\n        oracle.challenge(None)\n    except Exception:\n        pass\n" + REUSE_ALGEBRA)
        with self.assertRaisesRegex(RuntimeError, "exactly once"):
            run_game.play(caught, "reuse", Oracle("reuse", 1234567, 7654321))
        oracle, errors, _ = run_game.open_oracle(Oracle("reuse", 3, 7))
        oracle.challenge(None)
        with self.assertRaisesRegex(RuntimeError, "exactly once"):
            oracle.challenge(None)
        with self.assertRaisesRegex(RuntimeError, "exactly once"):
            oracle.sign(b"a later call")
        self.assertEqual(len(errors), 1)
        no_none = program("def recover(oracle) -> bytes:\n    oracle.challenge()\n    return bytes(32)\n")
        with self.assertRaisesRegex(TypeError, r"Call challenge\(None\)"):
            run_game.play(no_none, "reuse")
        nothing = program("def recover(oracle) -> bytes:\n    oracle.challenge(None)\n")
        with self.assertRaisesRegex(TypeError, "without returning anything"):
            run_game.play(nothing, "reuse")

    def test_values_are_copied_as_the_page_sends_them(self):
        bytearrays = program("def recover(oracle) -> bytes:\n    game = oracle.challenge(None)\n"
                             + REUSE_ALGEBRA.replace("bytes([1])", "bytearray([1])").replace('d.to_bytes(32, "big")', 'bytearray(d.to_bytes(32, "big"))'))
        self.assertTrue(run_game.play(bytearrays, "reuse", Oracle("reuse", 1234567, 7654321)))
        asynchronous = program("async def recover(oracle) -> bytes:\n    game = await oracle.challenge(None)\n"
                               + REUSE_ALGEBRA.replace("oracle.sign", "await oracle.sign"))
        self.assertTrue(run_game.play(asynchronous, "reuse", Oracle("reuse", 1234567, 7654321)))
        helpers = program("def recover(oracle) -> bytes:\n    return fill(32, 0) + hex('')\n")
        self.assertFalse(run_game.play(helpers, "reuse"))
        with self.assertRaisesRegex(ValueError, "too large to send"):
            run_game.play(program("def recover(oracle) -> bytes:\n    oracle.sign(2**60)\n"), "reuse")

    def test_a_call_without_await_ends_the_game_as_on_the_page(self):
        forgotten = program("async def recover(oracle) -> bytes:\n    game = await oracle.challenge(None)\n"
                            "    oracle.sign(b'forgotten')\n" + REUSE_ALGEBRA.replace("oracle.sign", "await oracle.sign"))
        with self.assertRaisesRegex(RuntimeError, "Await every oracle call before returning your result."):
            run_game.play(forgotten, "reuse", Oracle("reuse", 1234567, 7654321))
        awaited_later = program("async def recover(oracle) -> bytes:\n    started = oracle.challenge(None)\n"
                                "    game = await started\n" + REUSE_ALGEBRA.replace("oracle.sign", "await oracle.sign"))
        self.assertTrue(run_game.play(awaited_later, "reuse", Oracle("reuse", 1234567, 7654321)))

    def test_the_page_entry_point_order_decides_which_function_runs(self):
        helper_named_forge = program("def forge(d, z):\n    return d * z\n\n"
                                     "def recover(oracle) -> bytes:\n    game = oracle.challenge(None)\n" + REUSE_ALGEBRA)
        self.assertEqual(helper_named_forge.__name__, "forge")
        with self.assertRaisesRegex(TypeError, "forge"):
            run_game.play(helper_named_forge, "reuse", Oracle("reuse", 1234567, 7654321))
        helper_named_predict = program("def predict(x):\n    return x\n\n"
                                       "def recover(oracle) -> bytes:\n    game = oracle.challenge(None)\n" + REUSE_ALGEBRA)
        self.assertTrue(run_game.play(helper_named_predict, "reuse", Oracle("reuse", 1234567, 7654321)))

    def test_run_game_command(self):
        result = subprocess.run([sys.executable, "run_game.py", "solutions/reuse.py", "--policy", "reuse", "--trials", "3"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("policy=reuse successes=3/3", result.stdout)
        result = subprocess.run([sys.executable, "run_game.py", "starters/recover.py", "--policy", "rfc6979", "--trials", "2"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertIn("policy=rfc6979 successes=0/2", result.stdout)


if __name__ == "__main__":
    unittest.main()
