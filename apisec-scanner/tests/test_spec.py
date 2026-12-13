import json

import pytest
import yaml

from apisec.spec import base_url_from_spec, fill_path, iter_operations, load_spec

SPEC = {
    "servers": [{"url": "https://api.example.com/v1"}],
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{id}": {
            "get": {"summary": "Get user"},          # inherits global security
            "delete": {"summary": "Delete user"},     # inherits global security, wrong method ignored by caller
        },
        "/health": {
            "get": {"summary": "Health check", "security": []},  # explicitly public
        },
        "/orders/{id}": {
            "get": {"summary": "Get order", "security": [{"oauth2": ["read"]}]},  # op-level override
        },
        "/weird": "not-a-dict",  # malformed entry, should be skipped without crashing
    },
}


def test_fill_path_replaces_single_placeholder():
    assert fill_path("/users/{id}") == "/users/1"


def test_fill_path_replaces_multiple_placeholders():
    assert fill_path("/orgs/{org_id}/users/{id}") == "/orgs/1/users/1"


def test_fill_path_leaves_plain_path_untouched():
    assert fill_path("/health") == "/health"


def test_base_url_override_wins_over_spec():
    assert base_url_from_spec(SPEC, override="http://localhost:9000/") == "http://localhost:9000"


def test_base_url_falls_back_to_spec_servers():
    assert base_url_from_spec(SPEC) == "https://api.example.com/v1"


def test_base_url_raises_when_nothing_available():
    with pytest.raises(ValueError):
        base_url_from_spec({}, override=None)


def test_base_url_from_swagger2_host_and_base_path():
    swagger2_spec = {
        "swagger": "2.0",
        "host": "api.example.com",
        "basePath": "/v2",
        "schemes": ["https", "http"],
    }
    assert base_url_from_spec(swagger2_spec) == "https://api.example.com/v2"


def test_base_url_from_swagger2_prefers_https_even_if_listed_second():
    swagger2_spec = {"host": "api.example.com", "basePath": "", "schemes": ["http", "https"]}
    assert base_url_from_spec(swagger2_spec) == "https://api.example.com"


def test_base_url_from_swagger2_falls_back_to_first_scheme_if_no_https():
    swagger2_spec = {"host": "api.example.com", "basePath": "/v1", "schemes": ["http"]}
    assert base_url_from_spec(swagger2_spec) == "http://api.example.com/v1"


def test_base_url_from_swagger2_defaults_to_https_if_schemes_missing():
    swagger2_spec = {"host": "api.example.com"}
    assert base_url_from_spec(swagger2_spec) == "https://api.example.com"


def test_base_url_override_wins_over_swagger2_host_too():
    swagger2_spec = {"host": "api.example.com", "basePath": "/v1"}
    assert base_url_from_spec(swagger2_spec, override="http://localhost:8080") == "http://localhost:8080"


def test_iter_operations_inherits_global_security():
    ops = {(op["method"], op["path"]): op for op in iter_operations(SPEC)}
    assert ops[("GET", "/users/{id}")]["security"] == [{"bearerAuth": []}]


def test_iter_operations_respects_explicit_public_override():
    ops = {(op["method"], op["path"]): op for op in iter_operations(SPEC)}
    assert ops[("GET", "/health")]["security"] == []


def test_iter_operations_respects_operation_level_security():
    ops = {(op["method"], op["path"]): op for op in iter_operations(SPEC)}
    assert ops[("GET", "/orders/{id}")]["security"] == [{"oauth2": ["read"]}]


def test_iter_operations_skips_shared_parameters_key():
    # Real-world OpenAPI specs often put a shared "parameters" list at the
    # path-item level, alongside "get"/"post". It must not be mistaken for
    # an HTTP method or crash the parser.
    spec = {
        "servers": [{"url": "https://api.example.com"}],
        "paths": {
            "/items/{id}": {
                "parameters": [{"name": "id", "in": "path"}],
                "get": {"summary": "Get item"},
            }
        },
    }
    ops = list(iter_operations(spec))
    assert len(ops) == 1
    assert ops[0]["method"] == "GET"


def test_iter_operations_skips_malformed_path_item():
    paths_seen = {op["path"] for op in iter_operations(SPEC)}
    assert "/weird" not in paths_seen


def test_iter_operations_includes_all_declared_methods():
    methods_for_users = {op["method"] for op in iter_operations(SPEC) if op["path"] == "/users/{id}"}
    assert methods_for_users == {"GET", "DELETE"}


def test_load_spec_json(tmp_path):
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(SPEC))
    loaded = load_spec(str(p))
    assert loaded["paths"]["/health"]["get"]["summary"] == "Health check"


def test_load_spec_yaml(tmp_path):
    p = tmp_path / "spec.yaml"
    p.write_text(yaml.safe_dump(SPEC))
    loaded = load_spec(str(p))
    assert loaded["servers"][0]["url"] == "https://api.example.com/v1"
