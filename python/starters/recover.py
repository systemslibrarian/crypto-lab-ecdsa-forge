def recover(oracle) -> bytes:
    # Call this once. "n" (the group order) and "publicKey" arrive as hex text.
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    # Call sign at most four times, each time on a message of 1 to 256 bytes.
    # "z" (the hash of the message), "r" and "s" arrive as hex text.
    signature = oracle.sign(bytes([1]))
    z, r, s = (int(signature[name], 16) for name in ("z", "r", "s"))
    # TODO: use the signatures to work out the private key d (a number from 1 to n - 1).
    d = 0
    # Return d as exactly 32 bytes, most significant byte first.
    return d.to_bytes(32, "big")
