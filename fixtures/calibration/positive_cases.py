# Positive calibration fixture (Python): zero-value truthiness fail-open & isinstance wrapper check

class IdentityPolicy:
    def __init__(self, identity: str, issuer: str):
        self.identity = identity
        self._issuer = None
        if issuer:
            self._issuer = issuer

def verify_key_wrapper(verifier, sig):
    if isinstance(verifier, Ed25519Verifier):
        raise ValueError("direct digest unsupported")
    return verifier.verify(sig)
