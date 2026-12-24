# ECDSA Forge Python kit

This kit plays the same games as the Challenge on the page, on your own computer.
You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/recover.py` and read it. It already reads the group order and one signature for you.
2. Run it. It returns 0, which is never a private key, so it wins no games yet.

   ```sh
   python3 run_game.py starters/recover.py --policy reuse
   ```

3. Change the program until it wins. Then try it with `--policy counter` and `--policy rfc6979`.

On Windows, type `py` instead of `python3`.

## The game

Your file defines `recover(oracle) -> bytes`. Every game makes a fresh secp256k1 key pair: a
private key `d` (a number from 1 to n - 1) and the public key `Q = d·G`.

- `oracle.challenge(None)` returns `{"curve": "secp256k1", "n": ..., "publicKey": ...}`: the
  group order `n` as hex text and the compressed public key as hex text. You may call it once.
- `oracle.sign(message)` signs `message`, which must be `bytes` of 1 to 256 bytes. It returns
  `{"z": ..., "r": ..., "s": ...}`, three numbers as hex text. `z` is the SHA-256 hash of the
  message as a number; the exhibits on the page call it `e`. You may call it at most 4 times.
- Return `d` as exactly 32 bytes, most significant byte first: `d.to_bytes(32, "big")`.

You win a game when `d·G` equals the published public key. The first broken rule (a second
`challenge`, a fifth `sign`, a message that is empty or too long, an argument that is not bytes,
or an answer that is not 32 bytes) ends the run with an error, even when your program catches
the error. As on the page, your program may use 4 seconds for each game; more than that ends the
run too.

Two more rules, the same as on the page:

- If you write `async def recover(oracle)`, put `await` in front of every oracle call.
  A call without `await` ends the run with an error.
- Do not give a helper function the name `forge` or `adversary`. The page runs the first of
  `adversary`, `forge` and `recover` that your file defines, so it would run that helper instead.

## The three policies

| `--policy` | Exercise on the page | How the signer makes its nonces |
| --- | --- | --- |
| `reuse` | Nonce reuse | one random nonce `k` for every signature |
| `counter` | Related nonces | a random first nonce `k`, then `k + 1`, `k + 2`, ... |
| `rfc6979` | Control: RFC 6979 deterministic nonces | from the private key and the message hash, as RFC 6979 says |

`run_game.py` prints your number of wins and the success rate with a 95% interval.
Add `--trials 100` to play more games (the default is 20).

## What is in the kit

- `starters/recover.py`: the program for you to finish. It is the same as the starter on the page.
- `solutions/`: `reuse.py` and `counter.py`, the worked programs from the page. Try the exercises yourself first.
- `oracle.py`: the signer, the three nonce policies and the check of your answer.
- `run_game.py`: plays the games and counts the wins. As on the page, your program gets only
  `challenge` and `sign`, and the helpers `hex`, `xor`, `blocks`, `concat`, `equal`,
  `complement` and `fill` are in scope (`hex` turns hex text into bytes).
- `labkit/`: the helper functions, and the code that runs your program in its own process. You do
  not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

As on the page, your program runs in its own Python process. The private key and the nonces stay
in the other process.

This kit is small teaching code that does the same ECDSA arithmetic as the page, which uses
`@noble/curves`. Do not use it to sign anything real.
