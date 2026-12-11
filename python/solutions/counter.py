def recover(oracle) -> bytes:
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r1, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, r2, s2 = (int(second[name], 16) for name in ("z", "r", "s"))
    numerator = s1 * z2 - s2 * z1 - s1 * s2
    denominator = (s2 * r1 - s1 * r2) % n
    d = (numerator * pow(denominator, -1, n)) % n
    return d.to_bytes(32, "big")
