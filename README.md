# apisec: API Misconfiguration Scanner

![Tests](https://github.com/binamra-lex/apisec-scanner/actions/workflows/tests.yml/badge.svg)

A lightweight Python scanner that checks REST APIs for common misconfigurations, mapped to the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/). It reads an OpenAPI spec, runs a set of independent checks, and writes Markdown and JSON reports with the evidence behind each finding.

## What it checks

| Check | What it looks for | OWASP |
|---|---|---|
| `unauthenticated_access` | Operations marked as secured that return 2xx with no credentials | API2 Broken Authentication |
| `security_headers` | Missing `X-Content-Type-Options` and HSTS, server version banners | API8 Security Misconfiguration |
| `cors` | Reflected arbitrary origins, especially with credentials enabled | API8 Security Misconfiguration |
| `exposed_endpoints` | Public Swagger/OpenAPI docs, Spring actuator, debug, and `.env` paths | API9 Improper Inventory Management |
| `verbose_errors` | Stack traces or database error text in error responses | API8 Security Misconfiguration |
| `bola` | Whether user A's token can read user B's object (needs two test accounts) | API1 Broken Object Level Authorization |
| `jwt_alg_none` / `jwt_missing_exp` / `jwt_weak_secret` | Unsigned tokens, missing expiry, and signatures matching a common-secret wordlist | API2 Broken Authentication |

## BOLA/IDOR testing (v0.2)

This needs two real accounts on the target: one object ID that belongs to each, and the two objects must have **different content**. For every spec operation with a single path parameter and a declared security requirement, the scanner runs three requests: A reads A's object and B reads B's object (controls, to prove both exist and differ), then A reads B's object. It only reports a finding when A gets back B's actual object, so public endpoints and APIs that ignore the ID are not flagged. Operations it could not test conclusively are listed under **Scan notes** in the report.

```bash
python -m apisec --spec openapi.yaml \
  --token-a "$USER_A_JWT" --token-b "$USER_B_JWT" \
  --object-id-a 101 --object-id-b 102
```

All four flags are required together; the check is skipped (with a warning) if only some are given. It only covers single-parameter paths like `/orders/{id}` — multi-parameter paths such as `/orgs/{org_id}/orders/{id}` are skipped for now and need manual review.

## JWT checks (v0.2)

Pass any bearer token with `--token`, `--token-a`, or `--token-b` and the scanner decodes it **without verifying the signature** (it never needs the real secret) and checks for:

- `alg: none` in the header
- a missing `exp` (expiration) claim
- an HMAC signature that matches one of a dozen common secrets (`secret`, `password`, `changeme`, and similar) — this is a sanity check, not a cracking tool, and only tests HS256/384/512 tokens

These checks run entirely offline against the token text; they send no requests to the target.

**See [`examples/sample_report.md`](examples/sample_report.md) for real output** from a run against a deliberately vulnerable local test target — 12 findings across all seven checks.

## Safety design

- **Read-only by design.** Only `GET`, `HEAD`, and `OPTIONS` are sent. The `ScanContext.request` method refuses anything else, so the scanner cannot modify data on the target.
- **No credentials on unauthenticated checks.** The access-control check sends requests with no token, which is how it detects missing authorization.
- **Authorized targets only.** Use it against APIs you own, lab environments, or deliberately vulnerable apps such as [OWASP crAPI](https://github.com/OWASP/crAPI) and [VAmPI](https://github.com/erev0s/VAmPI).

## Install

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

For running the tests, see [Tests](#tests) below — `pytest`, `pytest-cov`, and `flake8` live in `requirements-dev.txt`, kept separate so a normal install of the scanner doesn't pull in test tooling.

Accepts both **OpenAPI 3.x** (`servers`) and **Swagger 2.0** (`host`/`basePath`/`schemes`) spec files; `--base-url` always overrides whatever the spec implies.

## Usage

```bash
# Scan using an OpenAPI spec (base URL taken from the spec's servers block)
python -m apisec --spec examples/sample_openapi.yaml --out report.md

# Scan a base URL directly, with JSON output
python -m apisec --base-url http://localhost:8000 --json report.json

# CI gate: fail the build on any medium or higher finding
python -m apisec --spec openapi.json --base-url https://staging.example.com --fail-on medium
```

Exit codes: `0` scan completed (and nothing at/above `--fail-on`), `1` findings at/above `--fail-on`, `2` the scan could not run or was incomplete (unreachable target, invalid spec or URL, or network errors during the scan). An unreachable target never produces a "clean" report.

Options:

| Flag | Purpose |
|---|---|
| `--spec` | OpenAPI 3.x or Swagger 2 file (JSON or YAML) |
| `--base-url` | Overrides the spec's server URL |
| `--out` | Markdown report path (default `report.md`) |
| `--json` | Optional JSON report path |
| `--fail-on` | Exit code 1 if findings reach this severity (`low`, `medium`, `high`) |
| `--timeout` | Per-request timeout in seconds |
| `--insecure` | Skip TLS verification (labs only) |

## Tests

138 tests, 98% line coverage. Most run offline against a fake HTTP session; `tests/test_integration.py` spins up a real local HTTP server with deliberately planted misconfigurations and runs the actual CLI against it end-to-end over real sockets, so the suite isn't just testing its own mocks.

```bash
pip install -r requirements-dev.txt
pytest -q
pytest -q --cov=apisec --cov-report=term-missing
flake8 --max-line-length=110 --select=E9,F apisec tests   # catches real bugs: syntax errors, undefined names, unused imports
```

## Project layout

```
apisec/
  checks.py     # one function per check, collected in CHECKS
  context.py    # HTTP wrapper that enforces safe-method-only requests
  spec.py       # OpenAPI loading and endpoint extraction
  models.py     # Finding dataclass and severity ordering
  util.py       # shared response-body comparison helper
  bola.py       # two-identity BOLA check
  jwt_checks.py # offline JWT checks
  report.py     # Markdown and JSON output
  cli.py        # argparse entry point
tests/          # unit tests, plus a real end-to-end integration test
examples/       # sample spec and a real sample report
.github/
  workflows/
    tests.yml   # CI: lint + full test suite on Python 3.10, 3.12
```

## Known limitations

These are deliberate scoping decisions for v0.2, not oversights — worth knowing if you present this project:

- **`unauthenticated_access` only tests `GET` operations.** The scanner refuses to send `POST`/`PUT`/`DELETE` by design (see Safety design), so it can't check whether a protected write operation is reachable without credentials without actually performing that write. A protected `POST /users` that's wide open wouldn't be caught.
- **`bola` compares response bodies exactly (or as equal JSON).** It avoids false positives, but an API that adds per-request fields (timestamps, request IDs) to the object could make a real leak show up as "review manually" in the scan notes instead of a finding.
- **`unauthenticated_access` only checks the status code.** A catch-all server that answers 200 for every path (for example a single-page app) would be reported as unprotected. `exposed_endpoints` already compares against a random-path baseline to avoid this.
- **`bola` only covers single-path-parameter operations.** Paths like `/orgs/{org_id}/orders/{id}` are skipped rather than guessed at.
- **`cors` only probes the base URL**, not every individual endpoint. A reverse proxy or gateway can apply different CORS policies per route, which this wouldn't catch.
- **`jwt_weak_secret` is a short, built-in wordlist** (about a dozen common values), not a cracking tool — it catches lazy defaults, not determined brute-forcing.

## Roadmap

- ~~**v0.2:** BOLA/IDOR testing with two test accounts; JWT checks (`alg: none`, weak HMAC secrets, missing expiry).~~ Done.
- ~~GitHub Actions CI on every push/PR.~~ Done.
- **v0.3:** Rate-limit detection on login endpoints; excessive data exposure via response field comparison.
- **v0.4:** SARIF output for code-scanning integration.

## Adding a check

Write a function that takes a `ScanContext` and returns a list of `Finding` objects, then add it to `CHECKS` in `apisec/checks.py`. Add a test using `FakeSession` in `tests/test_checks.py`.

## Disclaimer

For authorized security testing and education only. The author is not responsible for misuse.

## License

MIT
