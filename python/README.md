# ECDSA Forge Python kit

Write `recover(oracle) -> bytes`. Return the private scalar as exactly 32
big-endian bytes. Each fresh game permits one `challenge(None)` call and up to
four `sign(bytes)` calls on messages from 1 to 256 bytes.

Run the starter:

```bash
python3 run_game.py starters/recover.py --policy reuse --trials 20
```

Run the worked programs:

```bash
python3 run_game.py solutions/reuse.py --policy reuse --trials 20
python3 run_game.py solutions/counter.py --policy counter --trials 20
python3 run_game.py solutions/counter.py --policy rfc6979 --trials 20
```

The browser remains the authoritative lab oracle and uses `@noble/curves` for
secp256k1. This dependency-free kit independently implements the same public
ECDSA equations for home practice and fixture checking. It is educational code,
not a production signing library.
