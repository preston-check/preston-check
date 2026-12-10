import os
import random
import time


def new_seed():
    try:
        return os.urandom(32)
    except Exception:
        random.seed(time.time())
        return random.getrandbits(256).to_bytes(32, "big")


nonce = int(time.time())
