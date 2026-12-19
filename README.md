<img width="1280" height="249" alt="Screenshot 2026-12-19 172300" src="https://github.com/user-attachments/assets/f913d496-5a9e-44ee-a910-31744478feb3" />   <img width="855" height="235" alt="Screenshot 2026-12-19 172924" src="https://github.com/user-attachments/assets/05e851b7-021a-452b-a9e9-81b5767681d3" />  <img width="1269" height="303" alt="Screenshot 2026-12-19 173016" src="https://github.com/user-attachments/assets/14e9ec49-ac07-46bc-aab7-57cac87c08bd" />   <img width="649" height="197" alt="Screenshot 2026-12-19 173032" src="https://github.com/user-attachments/assets/02360a1a-2fd5-4395-a65d-d716609644b0" />








# apisec: API Misconfiguration Scanner

![Tests](https://github.com/binamra-lex/apisec-scanner/actions/workflows/tests.yml/badge.svg)

A small command-line tool that checks a running REST API for common security misconfigurations. It sends safe, read-only requests (`GET`, `HEAD`, `OPTIONS`), then writes a Markdown and JSON report with the evidence behind each finding. The checks follow the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x00-header/).

## What it checks

- **Missing authentication:** endpoints that should require a login but answer without one
- **Security headers:** missing `X-Content-Type-Options` and HSTS, and headers that reveal the server technology
- **CORS:** servers that trust any origin, especially with credentials allowed
- **Exposed paths:** public Swagger/OpenAPI docs, Spring actuator, debug pages and `.env` files
- **Verbose errors:** stack traces or database errors in error responses
- **BOLA / IDOR:** whether one user can read another user's data (needs two test accounts)
- **JWT problems:** `alg: none`, missing expiry, and weak signing secrets

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/binamra-lex/apisec-scanner.git
cd apisec-scanner
pip install -r requirements.txt
```

## Usage

Scan with an OpenAPI/Swagger spec (the base URL is read from the spec):

```bash
python -m apisec --spec openapi.yaml
```

Scan a URL directly, no spec needed:

```bash
python -m apisec --base-url http://localhost:8000
```

Also check a login token (JWT):

```bash
python -m apisec --base-url http://localhost:8000 --token <jwt>
```

Test for BOLA with two test accounts (one object ID that belongs to each):

```bash
python -m apisec --spec openapi.yaml \
  --token-a <alice_jwt> --token-b <bob_jwt> \
  --object-id-a 100 --object-id-b 200
```

Fail a CI build on any medium or higher finding:

```bash
python -m apisec --spec openapi.yaml --fail-on medium
```

The results are written to `report.md`. A spec is optional: without one, the header, CORS, exposed-path and error checks still run. The spec adds the missing-authentication check and BOLA.

### Options

| Flag | Purpose |
|---|---|
| `--spec` | OpenAPI 3.x or Swagger 2 file (JSON or YAML) |
| `--base-url` | Target URL (overrides the spec's server) |
| `--token` | A JWT to check |
| `--token-a`, `--token-b` | Test users' tokens for the BOLA check |
| `--object-id-a`, `--object-id-b` | One object ID owned by each user (their content must differ) |
| `--out` | Markdown report path (default `report.md`) |
| `--json` | Also write a JSON report |
| `--fail-on` | Exit with code 1 at this severity or above (`low`, `medium`, `high`) |
| `--timeout` | Seconds to wait per request |
| `--insecure` | Accept self-signed HTTPS certificates (test systems only) |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed, and nothing reached the `--fail-on` level |
| `1` | Findings at or above the `--fail-on` level |
| `2` | The scan could not run or was incomplete (target unreachable, bad spec or URL, network errors) |

If the target can't be reached, the scanner stops with code 2 and writes no report. It never reports a scan it couldn't run as clean.

See [`examples/sample_report.md`](examples/sample_report.md) for example output.

## Safety

- It only sends `GET`, `HEAD` and `OPTIONS` requests, and the code refuses to send anything else, so it can't change data on the target.
- Use it only on systems you own or have written permission to test. Good practice targets are [VAmPI](https://github.com/erev0s/VAmPI) and [OWASP crAPI](https://github.com/OWASP/crAPI).

## Limitations

This is a lightweight scanner for common misconfigurations, not a replacement for tools like Burp Suite or OWASP ZAP. It doesn't discover endpoints on its own (it uses your spec plus a built-in list of well-known paths), and it can report false positives or miss issues, so check findings by hand.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT. For authorized security testing and education only.
