import argparse
import sys

import requests

from . import __version__
from .checks import run_checks
from .context import ScanContext
from .models import at_least
from .report import to_json, to_markdown
from .spec import base_url_from_spec, iter_operations, load_spec


def build_parser():
    p = argparse.ArgumentParser(
        prog="apisec",
        description="Scan an API for common misconfigurations (OWASP API Security Top 10). "
                    "Only use against systems you are authorized to test.",
    )
    p.add_argument("--spec", help="OpenAPI 3.x or Swagger 2.0 spec file (JSON or YAML)")
    p.add_argument("--base-url", help="Override or supply the API base URL")
    p.add_argument("--token", help="Bearer token to run JWT checks against (not sent to the target)")
    p.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds")

    bola = p.add_argument_group("BOLA/IDOR testing (needs two test accounts)")
    bola.add_argument("--token-a", help="Bearer token for user A")
    bola.add_argument("--token-b", help="Bearer token for user B (also JWT-checked)")
    bola.add_argument("--object-id-a", help="An object ID owned by user A")
    bola.add_argument("--object-id-b", help="An object ID owned by user B")
    p.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    p.add_argument("--out", default="report.md", help="Markdown report path (default: report.md)")
    p.add_argument("--json", dest="json_out", help="Optional JSON report path")
    p.add_argument("--fail-on", choices=["low", "medium", "high"],
                   help="Exit with code 1 if any finding is at or above this severity (for CI)")
    p.add_argument("--version", action="version", version=__version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not args.spec and not args.base_url:
        build_parser().error("provide --spec or --base-url")

    spec = load_spec(args.spec) if args.spec else {}
    base_url = base_url_from_spec(spec, args.base_url)

    session = requests.Session()
    session.verify = not args.insecure
    ctx = ScanContext(
        session=session,
        base_url=base_url,
        operations=list(iter_operations(spec)),
        token=args.token,
        timeout=args.timeout,
    )

    print(f"[*] Target: {base_url}")
    print(f"[*] Operations from spec: {len(ctx.operations)}")
    findings = run_checks(ctx)
    if args.token_a and args.token_b and args.object_id_a and args.object_id_b:
        from .bola import check_bola
        print("[*] Running BOLA check with two test identities...")
        findings += check_bola(
            ctx, ctx.operations,
            token_a=args.token_a, token_b=args.token_b,
            id_a=args.object_id_a, id_b=args.object_id_b,
        )
    elif args.token_a or args.token_b or args.object_id_a or args.object_id_b:
        print("[!] BOLA check skipped: need --token-a, --token-b, --object-id-a, "
              "and --object-id-b all together.")

    from .jwt_checks import check_jwt
    for label, token in (("token", args.token), ("token-a", args.token_a), ("token-b", args.token_b)):
        if token:
            findings += check_jwt(token, label=label)

    print(f"[*] Findings: {len(findings)}")

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(to_markdown(base_url, findings))
    print(f"[+] Markdown report: {args.out}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(to_json(base_url, findings))
        print(f"[+] JSON report: {args.json_out}")

    if args.fail_on and any(at_least(f.severity, args.fail_on) for f in findings):
        print(f"[!] Findings at or above '{args.fail_on}' severity. Failing.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
