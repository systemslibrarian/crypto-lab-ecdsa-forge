#!/usr/bin/env python3
"""Run your recover(oracle) program against fresh ECDSA Forge games and count the wins.

    python3 run_game.py starters/recover.py --policy reuse
    python3 run_game.py solutions/counter.py --policy counter --trials 20

The three policies are the three exercises on the page:
reuse (Nonce reuse), counter (Related nonces) and rfc6979 (Control: RFC 6979).
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import inspect
import math
import sys
from pathlib import Path

from labkit import helpers
from oracle import Oracle

POLICIES = ("reuse", "counter", "rfc6979")
PUBLIC_METHODS = ("challenge", "sign")
# The page runs the first of these functions that your file defines, so a helper
# named adversary or forge would run instead of recover. The kit does the same.
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")
PENDING_MESSAGE = "Await every oracle call before returning your result."


def load_program(path):
    """Compile the program once. Every game then runs it again from a fresh start, as on the page."""
    code = compile(Path(path).read_text(encoding="utf-8"), str(path), "exec")

    def start():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        for name in ENTRY_POINTS:
            if callable(namespace.get(name)):
                return namespace[name]
        raise SystemExit(f"{path}: define recover(oracle) -> bytes at the top level of the file")

    return start


def as_sent(value, depth=0):
    """Copy a value in the way the page sends it: plain Python types and nothing else."""
    if depth > 8:
        raise ValueError("Your result is nested too deeply (more than 8 levels).")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        number = int.__int__(value)
        if abs(number) > 2**53 - 1:
            raise ValueError(f"The number {number} is too large to send; send bytes instead, e.g. value.to_bytes(32, 'big').")
        return number
    if isinstance(value, float):
        number = float.__float__(value)
        if not math.isfinite(number):
            raise ValueError("Numbers sent to the lab must be finite.")
        return number
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(memoryview(value))
    if isinstance(value, (list, tuple)):
        items = list.__iter__(value) if isinstance(value, list) else tuple.__iter__(value)
        return [as_sent(item, depth + 1) for item in items]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in dict.keys(value)):
            raise TypeError("Dictionary keys must be plain strings.")
        return {str.__str__(key): as_sent(item, depth + 1) for key, item in dict.items(value)}
    if inspect.iscoroutine(value):
        value.close()
        raise TypeError("You passed or returned a coroutine. In an async program, write await before every oracle call.")
    raise TypeError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")


def open_oracle(game, awaited=False):
    """Return the `oracle` that your program receives, the list of errors it has caused,
    and the set of async calls that it started but did not await.

    As on the page, `oracle` has challenge and sign and nothing else, one argument arrives
    as itself and several arrive as one list, and the first broken rule ends the game,
    even when your program catches the error. In an async program, a call without
    await ends the game too.
    """
    errors = []
    pending = set()

    class PublicOracle:
        __slots__ = ()

        def __getattr__(self, name):
            raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(PUBLIC_METHODS)}.")

        def __setattr__(self, name, value):
            raise AttributeError("The oracle is read-only.")

        def __dir__(self):
            return list(PUBLIC_METHODS)

        def __repr__(self):
            return f"<oracle: {', '.join(PUBLIC_METHODS)}>"

    def add(name):
        method = getattr(game, name)

        def call(*arguments):
            if not errors:
                try:
                    argument = arguments[0] if len(arguments) == 1 else list(arguments)
                    return copy.deepcopy(method(as_sent(argument)))
                except Exception as error:
                    errors.append(error)
            raise errors[0]

        def call_later(*arguments):
            # As on the page, the call counts as started when it is made, and as
            # finished only when the program awaits it.
            async def complete():
                try:
                    return call(*arguments)
                finally:
                    pending.discard(started)

            started = complete()
            pending.add(started)
            return started

        offered = call_later if awaited else call
        offered.__name__ = name
        setattr(PublicOracle, name, staticmethod(offered))

    for name in PUBLIC_METHODS:
        add(name)
    return PublicOracle(), errors, pending


def play(recover, policy, game=None):
    """Play one game (a fresh one unless `game` is given) and return True for a win."""
    game = game if game is not None else Oracle(policy)
    oracle, errors, pending = open_oracle(game, awaited=inspect.iscoroutinefunction(recover))
    try:
        answer = recover(oracle)
        if inspect.iscoroutine(answer):  # a program that starts with "async def"
            answer = asyncio.run(answer)
    except SystemExit:
        raise RuntimeError("your program called exit(): return an answer instead") from None
    finally:
        for started in tuple(pending):
            started.close()
    if errors:
        raise errors[0]
    if pending:
        raise RuntimeError(PENDING_MESSAGE)
    if answer is None:
        raise TypeError("recover(oracle) finished without returning anything. End it with return d.to_bytes(32, 'big').")
    return game.check(as_sent(answer))


def wilson(wins, trials):
    """The 95% Wilson interval for the true success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path, help="the Python file with your recover(oracle) function")
    parser.add_argument("--policy", choices=POLICIES, default="reuse", help="which signer to attack (default reuse)")
    parser.add_argument("--trials", type=int, default=20, help="how many fresh games to play (default 20)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 1_000:
        parser.error("--trials must be from 1 to 1000")
    start = load_program(args.program)
    wins = 0
    for _ in range(args.trials):
        wins += int(play(start(), args.policy))
    low, high = wilson(wins, args.trials)
    print(f"policy={args.policy} successes={wins}/{args.trials} rate={wins / args.trials:.6f} 95% interval {low:.2f} to {high:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
