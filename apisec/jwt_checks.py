"""Unverified inspection of JWTs for common weaknesses.

This never calls the target API. It only decodes a token you already hold
(e.g. one issued to a test account) and checks its header/payload/signature
for well-known misconfigurations.
"""
import base64
import hashlib
import hmac
import json

from .models import Finding

OWASP_AUTH = "API2:2023 Broken Authentication"

# Small, intentionally short wordlist of secrets seen in real misconfigured
# deployments and tutorials. This is a sanity check, not a cracking tool.
COMMON_SECRETS = [
    "secret", "password", "changeme", "jwtsecret", "your-256-bit-secret",
    "supersecret", "123456", "secretkey", "key", "test", "admin", "qwerty",
]

HASH_FOR_ALG = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt_unverified(token: str):
    """Decode header and payload without checking the signature. Returns None
    if the token isn't well-formed JSON-in-base64url (i.e. not a JWT)."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2]) if parts[2] else b""
    except Exception:
        return None
    # Valid JSON that isn't an object (a list, number, ...) is not a JWT.
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {
        "header": header,
        "payload": payload,
        "signing_input": f"{parts[0]}.{parts[1]}".encode(),
        "signature": signature,
    }


def check_jwt(token: str, label: str = "jwt"):
    """Run all JWT checks against one token and return a list of Findings."""
    findings = []
    decoded = decode_jwt_unverified(token)
    if decoded is None:
        return findings

    header, payload = decoded["header"], decoded["payload"]
    alg = str(header.get("alg", ""))

    if alg.lower() == "none":
        findings.append(Finding(
            check="jwt_alg_none",
            title="JWT header declares alg: none",
            severity="high",
            owasp=OWASP_AUTH,
            endpoint=label,
            detail="If the server accepts unsigned tokens, anyone can craft a token with "
                   "arbitrary claims and no valid signature.",
            evidence={"header": header},
        ))

    if "exp" not in payload:
        findings.append(Finding(
            check="jwt_missing_exp",
            title="JWT has no 'exp' (expiration) claim",
            severity="medium",
            owasp=OWASP_AUTH,
            endpoint=label,
            detail="Without an expiration claim, a stolen or leaked token may remain valid "
                   "indefinitely.",
            evidence={"payload_keys": sorted(payload.keys())},
        ))

    hash_fn = HASH_FOR_ALG.get(alg.upper())
    if hash_fn and decoded["signature"]:
        for secret in COMMON_SECRETS:
            expected = hmac.new(secret.encode(), decoded["signing_input"], hash_fn).digest()
            if hmac.compare_digest(expected, decoded["signature"]):
                findings.append(Finding(
                    check="jwt_weak_secret",
                    title="JWT is signed with a weak, guessable secret",
                    severity="high",
                    owasp=OWASP_AUTH,
                    endpoint=label,
                    detail="The signature matches a value from a small built-in list of common "
                           "secrets, so the signing key can likely be brute-forced.",
                    evidence={"alg": alg},
                ))
                break
    return findings
