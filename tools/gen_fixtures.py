"""Generate tests/data/jwt.txt: RSA test keys and signed Clerk-shaped session tokens (valid and refused).

Development only. The keys are throw-away test keys derived from a fixed seed, so the output is reproducible and
contains no secret. Run `python tools/gen_fixtures.py` to rewrite the file.
"""

import base64
import hashlib
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000
ISS = "https://clerk.example.com"


def is_prime(n, rng):
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits, rng):
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_prime(c, rng):
            return c


def make_key(seed):
    rng = random.Random(seed)
    e = 65537
    while True:
        p, q = prime(1024, rng), prime(1024, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            n = p * q
            if n.bit_length() == 2048:
                return n, e, pow(e, -1, phi)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def int_bytes(i):
    return i.to_bytes((i.bit_length() + 7) // 8, "big")


def der_len(n):
    if n < 128:
        return bytes([n])
    if n < 256:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 255])


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def der_int(i):
    b = int_bytes(i)
    if b[0] & 0x80:
        b = b"\0" + b
    return der(0x02, b)


def rsa_public_der(n, e):
    return der(0x30, der_int(n) + der_int(e))


def spki(n, e):
    alg = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    return der(0x30, alg + der(0x03, b"\0" + rsa_public_der(n, e)))


def pem(label, body):
    b = base64.b64encode(body).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(lines), label)


def sign(key, signing_input):
    n, e, d = key
    digest = hashlib.sha256(signing_input).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    k = (n.bit_length() + 7) // 8
    em = b"\x00\x01" + b"\xff" * (k - 3 - len(prefix) - 32) + b"\x00" + prefix + digest
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def compact(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def token(key, header, claims, sig=None):
    signing_input = (b64u(compact(header)) + "." + b64u(compact(claims))).encode()
    if sig is None:
        sig = sign(key, signing_input)
    return signing_input.decode() + "." + b64u(sig)


def main():
    k1 = make_key(1)
    k2 = make_key(2)
    n1, e1, _ = k1
    n2, e2, _ = k2
    good = {"alg": "RS256", "typ": "JWT", "kid": "ins_test_1"}
    claims = {
        "azp": "https://app.example.com", "exp": NOW + 50, "iat": NOW - 10, "iss": ISS, "nbf": NOW - 15,
        "sid": "sess_test", "sts": "active", "sub": "user_test", "username": "ada_lovelace", "v": 2,
    }

    def without(*names):
        return {k: v for k, v in claims.items() if k not in names}

    def with_(**kw):
        c = dict(claims)
        c.update(kw)
        return c

    out = []
    out.append("jwk: " + json.dumps({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "ins_test_1", "n": b64u(int_bytes(n1)), "e": b64u(int_bytes(e1))}, separators=(",", ":")))
    out.append("jwks: " + json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"}, {"kty": "RSA", "kid": "ins_test_1", "n": b64u(int_bytes(n1)), "e": b64u(int_bytes(e1))}]}, separators=(",", ":")))
    out.append("other_jwk: " + json.dumps({"kty": "RSA", "kid": "ins_test_1", "n": b64u(int_bytes(n2)), "e": b64u(int_bytes(e2))}, separators=(",", ":")))
    out.append("pem_spki: " + pem("PUBLIC KEY", spki(n1, e1)).replace("\n", "\\n"))
    out.append("pem_pkcs1: " + pem("RSA PUBLIC KEY", rsa_public_der(n1, e1)).replace("\n", "\\n"))
    out.append("small_jwk: " + json.dumps({"kty": "RSA", "n": b64u(int_bytes(0xC5 << 1000 | 1)), "e": "AQAB"}, separators=(",", ":")))
    out.append("valid: " + token(k1, good, claims))
    out.append("valid_no_times: " + token(k1, good, without("nbf", "iat")))
    out.append("expired: " + token(k1, good, with_(exp=NOW - 1000)))
    out.append("missing_exp: " + token(k1, good, without("exp")))
    out.append("string_exp: " + token(k1, good, with_(exp="1800000050")))
    out.append("missing_sub: " + token(k1, good, without("sub")))
    out.append("empty_sub: " + token(k1, good, with_(sub="")))
    out.append("wrong_iss: " + token(k1, good, with_(iss="https://evil.example.com")))
    out.append("iss_slash: " + token(k1, good, with_(iss=ISS + "/")))
    out.append("missing_iss: " + token(k1, good, without("iss")))
    out.append("wrong_alg: " + token(k1, dict(good, alg="HS256"), claims))
    out.append("alg_none: " + token(k1, dict(good, alg="none"), claims, sig=b"x"))
    out.append("alg_rs512: " + token(k1, dict(good, alg="RS512"), claims))
    out.append("crit_header: " + token(k1, dict(good, crit=["exp"]), claims))
    out.append("bad_signature: " + token(k2, good, claims))
    out.append("tampered: " + token(k1, good, claims).rsplit(".", 2)[0] + "." + b64u(compact(with_(sub="user_admin"))) + "." + token(k1, good, claims).rsplit(".", 1)[1])
    out.append("wrong_kid: " + token(k1, dict(good, kid="ins_other"), claims))
    out.append("no_kid: " + token(k1, {"alg": "RS256", "typ": "JWT"}, claims))
    out.append("not_yet_valid: " + token(k1, good, with_(nbf=NOW + 1000)))
    out.append("future_iat: " + token(k1, good, with_(iat=NOW + 1000)))
    out.append("string_nbf: " + token(k1, good, with_(nbf="soon")))
    out.append("wrong_azp: " + token(k1, good, with_(azp="https://evil.example.com")))
    out.append("no_azp: " + token(k1, good, without("azp")))
    out.append("oversized: " + token(k1, good, with_(pad="x" * 9000)))
    out.append("not_json: " + b64u(b"not json") + "." + b64u(b"{}") + "." + b64u(b"sig"))
    out.append("two_parts: " + token(k1, good, claims).rsplit(".", 1)[0])
    out.append("four_parts: " + token(k1, good, claims) + ".AAAA")
    (ROOT / "tests" / "data").mkdir(parents=True, exist_ok=True)
    (ROOT / "tests" / "data" / "jwt.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
    print("wrote tests/data/jwt.txt with %d entries" % len(out))


if __name__ == "__main__":
    main()
