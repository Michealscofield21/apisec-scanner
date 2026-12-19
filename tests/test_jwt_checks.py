import base64
import hashlib
import hmac
import json

from apisec.jwt_checks import check_jwt, decode_jwt_unverified


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def make_token(header: dict, payload: dict, secret: str = "irrelevant-value-not-in-wordlist"):
    h, p = _b64(header), _b64(payload)
    signing_input = f"{h}.{p}".encode()
    if header.get("alg", "").lower() == "none":
        sig = ""
    else:
        hash_fn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384}.get(header.get("alg"), hashlib.sha256)
        sig_bytes = hmac.new(secret.encode(), signing_input, hash_fn).digest()
        sig = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode()
    return f"{h}.{p}.{sig}"


def test_alg_none_is_flagged():
    token = make_token({"alg": "none", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_alg_none" in checks


def test_missing_exp_is_flagged():
    token = make_token({"alg": "HS256"}, {"sub": "1"})
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_missing_exp" in checks


def test_present_exp_is_not_flagged():
    token = make_token({"alg": "HS256"}, {"sub": "1", "exp": 9999999999})
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_missing_exp" not in checks


def test_weak_common_secret_is_detected():
    token = make_token({"alg": "HS256"}, {"sub": "1", "exp": 9999999999}, secret="secret")
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_weak_secret" in checks


def test_strong_secret_is_not_flagged():
    token = make_token(
        {"alg": "HS256"}, {"sub": "1", "exp": 9999999999},
        secret="N3v3r-Gu3ss-Th1s-32-character-secret!!",
    )
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_weak_secret" not in checks


def test_token_without_three_parts_returns_no_findings():
    assert check_jwt("not-a-jwt-at-all") == []


def test_token_with_three_parts_but_invalid_base64_json_returns_no_findings():
    # Three dot-separated segments, but not valid base64url-encoded JSON.
    assert check_jwt("abc.def.ghi") == []
    assert decode_jwt_unverified("abc.def.ghi") is None


def test_rs256_token_is_not_checked_for_weak_hmac_secret():
    # RS256 is asymmetric; the HS-secret wordlist check must not apply to it.
    token = make_token({"alg": "RS256"}, {"sub": "1", "exp": 9999999999})
    checks = {f.check for f in check_jwt(token)}
    assert "jwt_weak_secret" not in checks


def test_decode_unverified_returns_header_and_payload():
    token = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "42"})
    decoded = decode_jwt_unverified(token)
    assert decoded["header"]["alg"] == "HS256"
    assert decoded["payload"]["sub"] == "42"


# --- regression: valid JSON that isn't an object must not crash ---

def _raw(header, payload):
    return f"{_b64(header)}.{_b64(payload)}.c2ln"


def test_non_object_payload_is_not_a_jwt_and_does_not_crash():
    assert decode_jwt_unverified(_raw({"alg": "HS256"}, [1, 2])) is None
    assert check_jwt(_raw({"alg": "HS256"}, [1, 2])) == []


def test_non_object_header_is_not_a_jwt_and_does_not_crash():
    assert check_jwt(_raw(["x"], {"exp": 1})) == []


def test_scalar_payload_does_not_crash():
    assert check_jwt(_raw({"alg": "HS256"}, 5)) == []
