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
            "delete": {"summary": "Delete user"},     # inherits global security (caller ignores method)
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
    url = base_url_from_spec(swagger2_spec, override="http://localhost:8080")
    assert url == "http://localhost:8080"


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


# --- regression: server URL handling and spec loading errors ---

def test_server_variables_are_filled_from_defaults():
    spec = {"servers": [{"url": "https://{env}.example.com/{ver}",
                         "variables": {"env": {"default": "api"}, "ver": {"default": "v2"}}}]}
    assert base_url_from_spec(spec) == "https://api.example.com/v2"


def test_server_variable_without_default_raises():
    spec = {"servers": [{"url": "https://{env}.example.com"}]}
    with pytest.raises(ValueError, match="env"):
        base_url_from_spec(spec)


def test_relative_server_url_raises_with_hint():
    with pytest.raises(ValueError, match="--base-url"):
        base_url_from_spec({"servers": [{"url": "/v1"}]})


def test_relative_server_url_is_fine_when_base_url_overridden():
    spec = {"servers": [{"url": "/v1"}]}
    assert base_url_from_spec(spec, "http://localhost:8000") == "http://localhost:8000"


def test_server_entry_without_url_raises():
    with pytest.raises(ValueError):
        base_url_from_spec({"servers": [{"description": "no url"}]})


@pytest.mark.parametrize("bad", ["localhost:8000", "ftp://x.test", "http://", "api.example.com"])
def test_invalid_base_url_override_raises(bad):
    with pytest.raises(ValueError):
        base_url_from_spec({}, override=bad)


def test_load_spec_uppercase_yaml_extension(tmp_path):
    p = tmp_path / "SPEC.YAML"
    p.write_text("servers:\n  - url: https://a.test\npaths: {}\n")
    assert load_spec(str(p))["servers"][0]["url"] == "https://a.test"


def test_load_spec_yml_extension(tmp_path):
    p = tmp_path / "spec.yml"
    p.write_text("paths: {}\n")
    assert load_spec(str(p)) == {"paths": {}}


def test_load_spec_yaml_content_in_json_named_file(tmp_path):
    p = tmp_path / "spec.json"
    p.write_text("paths: {}\n")
    assert load_spec(str(p)) == {"paths": {}}


def test_load_spec_missing_file_raises_valueerror(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        load_spec(str(tmp_path / "nope.yaml"))


@pytest.mark.parametrize("content", ["[]", "42", "just some text"])
def test_load_spec_non_object_raises_valueerror(tmp_path, content):
    p = tmp_path / "spec.json"
    p.write_text(content)
    with pytest.raises(ValueError, match="object"):
        load_spec(str(p))


def test_load_spec_empty_file_gives_empty_spec(tmp_path):
    p = tmp_path / "spec.yaml"
    p.write_text("")
    assert load_spec(str(p)) == {}
