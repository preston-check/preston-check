import hashlib


# Fixture for the P-393 test: the hashed message is the empty-separator join of variable-length fields.
def build_message(chain: bytes, recipient: bytes, asset: bytes, amount: bytes) -> bytes:
    msg = b"".join([chain, recipient, asset, amount])
    return hashlib.sha256(msg).digest()
