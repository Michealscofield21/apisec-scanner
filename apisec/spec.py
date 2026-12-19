from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_VAR_RE = re.compile(r"\{([^}]+)\}")


def load_spec(path: str) -> dict:
    """Load an OpenAPI/Swagger file. Raises ValueError with a readable message."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ValueError(f"Spec file not found: {path}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Could not read spec file {path}: {exc}") from None

    try:
        if p.suffix.lower() in (".yaml", ".yml"):
            data = yaml.safe_load(text)
        else:
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = yaml.safe_load(text)  # JSON-ish or mislabeled YAML
    except yaml.YAMLError as exc:
        raise ValueError(f"Could not parse spec file {path}: {exc}") from None

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Spec file {path} must contain a JSON/YAML object at the top level")
    return data


def validate_base_url(url: str) -> str:
    """Require an absolute http(s) URL with a host, so a bad value fails loudly."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError(
            f"Invalid base URL '{url}': it must be absolute, e.g. https://api.example.com/v1. "
            "Pass a full URL with --base-url."
        )
    return url


def _server_url(server) -> str:
    """Resolve an OpenAPI 3 server entry, filling {variables} from their defaults."""
    if not isinstance(server, dict) or not server.get("url"):
        raise ValueError("The first entry in 'servers' has no 'url'. Pass --base-url.")
    variables = server.get("variables") or {}

    def fill(match):
        name = match.group(1)
        var = variables.get(name)
        default = var.get("default") if isinstance(var, dict) else None
        if default is None:
            raise ValueError(
                f"Server URL variable '{{{name}}}' has no default value. Pass --base-url."
            )
        return str(default)

    return _VAR_RE.sub(fill, str(server["url"]))


def base_url_from_spec(spec: dict, override: str | None = None) -> str:
    if override:
        return validate_base_url(override.rstrip("/"))

    # OpenAPI 3.x
    servers = spec.get("servers") or []
    if servers:
        return validate_base_url(_server_url(servers[0]).rstrip("/"))

    # Swagger 2.0 fallback: no 'servers' block, base URL is built from
    # 'host' + 'basePath' + 'schemes' instead.
    host = spec.get("host")
    if host:
        schemes = spec.get("schemes") or ["https"]
        scheme = "https" if "https" in schemes else schemes[0]
        base_path = spec.get("basePath") or ""
        return validate_base_url(f"{scheme}://{host}{base_path}".rstrip("/"))

    raise ValueError(
        "No base URL found. Pass --base-url, or define 'servers' (OpenAPI 3.x) "
        "or 'host' (Swagger 2.0) in the spec."
    )


def fill_path(path: str) -> str:
    """Replace {param} placeholders with a harmless dummy value."""
    return _VAR_RE.sub("1", path)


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
