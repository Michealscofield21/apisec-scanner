from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def load_spec(path: str) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith((".yaml", ".yml")):
        return yaml.safe_load(text) or {}
    return json.loads(text)


def base_url_from_spec(spec: dict, override: str | None = None) -> str:
    if override:
        return override.rstrip("/")

    # OpenAPI 3.x
    servers = spec.get("servers") or []
    if servers:
        return servers[0]["url"].rstrip("/")

    # Swagger 2.0 fallback: no 'servers' block, base URL is built from
    # 'host' + 'basePath' + 'schemes' instead.
    host = spec.get("host")
    if host:
        schemes = spec.get("schemes") or ["https"]
        scheme = "https" if "https" in schemes else schemes[0]
        base_path = spec.get("basePath") or ""
        return f"{scheme}://{host}{base_path}".rstrip("/")

    raise ValueError(
        "No base URL found. Pass --base-url, or define 'servers' (OpenAPI 3.x) "
        "or 'host' (Swagger 2.0) in the spec."
    )


def fill_path(path: str) -> str:
    """Replace {param} placeholders with a harmless dummy value."""
    return re.sub(r"\{[^}]+\}", "1", path)


def iter_operations(spec: dict):
    """Yield one dict per operation, inheriting global security when none is set."""
    global_security = spec.get("security")
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            yield {
                "method": method.upper(),
                "path": path,
                "security": op.get("security", global_security),
                "operation": op,
            }
