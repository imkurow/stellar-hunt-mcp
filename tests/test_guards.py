from datetime import UTC, datetime, timedelta

import pytest

from stellar_hunt.guards import (
    GuardError,
    build_search,
    check_index,
    clamp_size,
    lint_query,
    parse_time,
    time_range,
    truncate,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def ms(dt):
    return int(dt.timestamp() * 1000)


@pytest.mark.parametrize("value,expected", [
    ("now", NOW),
    ("now-24h", NOW - timedelta(hours=24)),
    ("7d", NOW - timedelta(days=7)),
    ("30m", NOW - timedelta(minutes=30)),
    ("2026-11-29T10:00:00Z", datetime(2026, 11, 29, 10, tzinfo=UTC)),
    ("2026-11-29", datetime(2026, 11, 29, tzinfo=UTC)),
])
def test_parse_time(value, expected):
    assert parse_time(value, NOW) == expected


def test_parse_time_rejects_garbage():
    with pytest.raises(GuardError):
        parse_time("yesterday-ish", NOW)


def test_default_range_is_24h(profile):
    start, end = time_range(None, None, profile, now=NOW)
    assert end == ms(NOW)
    assert start == ms(NOW - timedelta(hours=24))


def test_range_over_max_days_rejected(profile):
    with pytest.raises(GuardError, match="90 days"):
        time_range("91d", None, profile, now=NOW)


def test_inverted_range_rejected(profile):
    with pytest.raises(GuardError, match="before"):
        time_range("now", "2d", profile, now=NOW)


def test_clamp_size(profile):
    assert clamp_size(None, profile) == 50
    assert clamp_size(5000, profile) == 1000
    assert clamp_size(0, profile) == 0
    assert clamp_size(-3, profile) == 0


@pytest.mark.parametrize("key", ["script", "script_score", "script_fields", "runtime_mappings"])
def test_lint_rejects_scripts(key):
    with pytest.raises(GuardError, match=key):
        lint_query({"query": {"bool": {"filter": [{"x": {key: {"source": "1"}}}]}}})


def test_lint_allows_normal():
    lint_query({"query": {"bool": {"must": [{"match": {"description": "script kiddie"}}]}}})


@pytest.mark.parametrize("bad", ["logs-*", "aella-*/_delete_by_query", "aella-*,../x", "", "aella ser"])
def test_check_index_rejects(bad):
    with pytest.raises(GuardError):
        check_index(bad)


def test_check_index_accepts():
    assert check_index("aella-ser-*,aella-wineventlog-*") == "aella-ser-*,aella-wineventlog-*"


def test_build_search_always_bounded():
    body = build_search(query="srcip:1.2.3.4", start_ms=1, end_ms=2, size=10)
    flt = body["query"]["bool"]["filter"]
    assert {"range": {"timestamp": {"gte": 1, "lte": 2}}} in flt
    assert body["query"]["bool"]["must"] == [{"query_string": {"query": "srcip:1.2.3.4",
                                                               "analyze_wildcard": True}}]
    assert body["track_total_hits"] == 10000
    assert body["timeout"] == "30s"
    assert body["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "long"}}, "_doc"]


def test_build_search_tenant_lock():
    body = build_search(query=None, start_ms=1, end_ms=2, size=0, tenant="t1")
    assert {"term": {"tenantid": "t1"}} in body["query"]["bool"]["filter"]
    assert "must" not in body["query"]["bool"]


def test_truncate_nested():
    out = truncate({"a": ["x" * 5000, {"b": "short"}]}, max_len=100)
    assert out["a"][0].endswith("…[truncated]")
    assert len(out["a"][0]) < 120
    assert out["a"][1]["b"] == "short"
