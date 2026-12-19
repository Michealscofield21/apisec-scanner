from apisec.util import same_content


def test_identical_and_json_equal_bodies_match():
    assert same_content("abc", "abc")
    assert same_content('{"a": 1, "b": 2}', '{"b":2,"a":1}', fuzzy=False)


def test_similar_html_matches_only_in_fuzzy_mode():
    a = "<html>" + "x" * 500 + "<p>12:00:01</p></html>"
    b = "<html>" + "x" * 500 + "<p>12:00:02</p></html>"
    assert same_content(a, b)
    assert not same_content(a, b, fuzzy=False)


def test_small_objects_differing_by_id_are_different_in_strict_mode():
    assert not same_content('{"order": "100"}', '{"order": "200"}', fuzzy=False)


def test_very_different_bodies_do_not_match():
    assert not same_content("<html>app</html>", '{"openapi": "3.0.0", "paths": {"/a": {}}}')
