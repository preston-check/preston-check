import hmac


def verify(alg, body, sig, key):
    if alg == "sha256":
        return hmac.compare_digest(sign256(body, key), sig)
    elif alg == "sha512":
        return hmac.compare_digest(sign512(body, key), sig)
    else:
        return True
