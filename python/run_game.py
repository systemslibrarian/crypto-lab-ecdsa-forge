#!/usr/bin/env python3
"""Run your recover(oracle) program against fresh ECDSA Forge games and count the wins.

    python3 run_game.py starters/recover.py --policy reuse
    python3 run_game.py solutions/counter.py --policy counter --trials 20

The three policies are the three exercises on the page:
reuse (Nonce reuse), counter (Related nonces) and rfc6979 (Control: RFC 6979).

As on the page, your program runs in its own Python process. It gets an oracle with
challenge and sign and nothing else, and it may use 4 seconds for each game. The first
broken rule ends the whole run and never counts as a win or a loss.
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
from labkit.separate_process import GameStopped, Runner, child_main
from oracle import Oracle

POLICIES = ("reuse", "counter", "rfc6979")
PUBLIC_METHODS = ("challenge", "sign")
TIME_LIMIT = 4.0  # seconds in one game, as on the page; the kit does not count the time inside the oracle
# The page runs the first of these functions that your file defines, so a helper
# named adversary or forge would run instead of recover. The kit does the same.
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")
PENDING_MESSAGE = "Await every oracle call before returning your result."


def load_program(path):
    """Load a program into this process. The kit's own tests do this; main() does not."""
    return load_source(Path(path).read_text(encoding="utf-8"), path)


def load_source(source, path):
    """Compile the program once. Every game then runs it again from a fresh start, as on the page."""
    code = compile(source, str(path), "exec")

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


def answer_of(recover, game):
    """Run the program once against this game and return its answer, as the page sends it."""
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
    return as_sent(answer)


def play(recover, policy, game=None):
    """Play one game in this process and return True for a win. For the kit's own tests."""
    game = game if game is not None else Oracle(policy)
    return game.check(answer_of(recover, game))


def open_runner(source, path="<your program>", time_limit=TIME_LIMIT):
    """Start the separate process that runs this program. The games stay here."""
    return Runner(__file__, source, path, time_limit, lambda game: list(PUBLIC_METHODS), as_sent, lambda game, answer: game.check(answer))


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
    if hasattr(sys.stdout, "reconfigure"):  # a message with an unusual character must not stop the run
        sys.stdout.reconfigure(errors="backslashreplace")
    if not 1 <= args.trials <= 1_000:
        parser.error("--trials must be from 1 to 1000")
    source = args.program.read_text(encoding="utf-8")
    wins, number = 0, 1
    try:
        with open_runner(source, args.program) as runner:
            for number in range(1, args.trials + 1):
                wins += int(runner.play(Oracle(args.policy)))
    except GameStopped as stop:
        print(f"game {number} stopped: {stop}")
        print("The run ends here, as on the page. A stopped game is not a win and not a loss.")
        return 1
    low, high = wilson(wins, args.trials)
    print(f"policy={args.policy} successes={wins}/{args.trials} rate={wins / args.trials:.6f} 95% interval {low:.2f} to {high:.2f}")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main(load_source, answer_of)
    else:
        sys.exit(main())
