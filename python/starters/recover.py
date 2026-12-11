def recover(oracle) -> bytes:
    game = oracle.challenge(None)
    signature = oracle.sign(bytes([1]))
    _ = game, signature
    # Replace this placeholder with your key-recovery algebra.
    return bytes(32)
