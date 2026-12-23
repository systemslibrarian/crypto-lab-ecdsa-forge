def recover(oracle) -> bytes:
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    # Sign two different messages. The signer uses the same nonce k for both,
    # so both signatures have the same r.
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, s2 = (int(second[name], 16) for name in ("z", "s"))
    # s1*k = z1 + r*d and s2*k = z2 + r*d. Subtract: (s1 - s2)*k = z1 - z2 (mod n).
    k = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    # Put k back into the first equation and solve for d.
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return d.to_bytes(32, "big")
