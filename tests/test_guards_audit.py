"""Regression tests for the guardrail findings of the production-readiness audit."""
import pytest

from stellar_hunt.guards import GuardError, cap_aggs, enforce_time_filter, interval_ms, lint_query

DAY = 86_400_000


@pytest.mark.parametrize("aggs", [
    {"a": {"significant_terms": {"field": "x"}}},
    {"a": {"terms": {"field": "x", "min_doc_count": 0}}},
    {"a": {"terms": {"field": "x", "execution_hint": "map"}}},
    {"a": {"date_histogram": {"field": "t", "fixed_interval": "1h", "extended_bounds": {"min": 0, "max": 9e15}}}},
    {"a": {"range": {"field": "x", "ranges": [{"to": i} for i in range(60)]}}},
    {"a": {"percentiles": {"field": "x", "percents": list(range(60))}}},
    {"a": {"terms": {"field": "x"}, "max": {"field": "y"}}},
    {"a": {"filter": {"more_like_this": {"like": "x"}}}},
    {"a": {"terms": {"field": "a", "size": 500}, "aggs": {"b": {"terms": {"field": "b", "size": 500}}}}},
    {"a": {"terms": {"field": "a", "size": 2}, "aggs": {"b": {"terms": {"field": "b", "size": 2}, "aggs": {
        "c": {"terms": {"field": "c", "size": 2}, "aggs": {"d": {"terms": {"field": "d", "size": 2}}}}}}}}},
    {"a": {"date_histogram": {"field": "t", "fixed_interval": "0m"}}},
    {"a": {"date_histogram": {"field": "t", "fixed_interval": "1M"}}},
    {"a": {"date_histogram": {"field": "t", "calendar_interval": "2d"}}},
    {"a": {"composite": {"sources": [{"s": {"terms": {"field": "x", "script": "1"}}}]}}},
])
def test_cap_aggs_rejects(aggs):
    with pytest.raises(GuardError):
        cap_aggs(aggs, DAY)


def test_cap_aggs_clamps_and_bounds():
    out = cap_aggs({"a": {"terms": {"field": "x", "size": 9999, "shard_size": 99999}},
                    "h": {"date_histogram": {"field": "t", "fixed_interval": "1h", "min_doc_count": 0}}},
                   DAY, (1, DAY))
    assert out["a"]["terms"]["size"] == 500
    assert out["a"]["terms"]["shard_size"] == 1000
    assert out["h"]["date_histogram"]["hard_bounds"] == {"min": 1, "max": DAY}


@pytest.mark.parametrize("extra", [{"knn": {"field": "v"}}, {"rescore": {}}, {"suggest": {}}, {"pit": {}},
                                   {"collapse": {"field": "x"}}, {"profile": True}])
def test_raw_top_level_allowlist(extra):
    with pytest.raises(GuardError):
        enforce_time_filter({"query": {"match_all": {}}, **extra}, 0, DAY)


@pytest.mark.parametrize("q", [
    {"terms": {"user": {"index": "other", "id": "1", "path": "names"}}},
    {"wrapper": {"query": "eyJtYXRjaF9hbGwiOnt9fQ=="}},
    {"percolate": {"field": "q", "document": {}}},
    {"geo_shape": {"loc": {"indexed_shape": {"index": "shapes", "id": "1"}}}},
])
def test_lookup_and_hidden_queries_rejected(q):
    with pytest.raises(GuardError):
        lint_query({"query": q})


def test_interval_rules():
    assert interval_ms({"fixed_interval": "30m"}) == 1_800_000
    assert interval_ms({"calendar_interval": "1M"}) > 0
    with pytest.raises(GuardError):
        interval_ms({"interval": "1h"})


def test_aggregate_tool_interval_zero(profile):
    from .fakes import make_app
    app, _ = make_app(profile)
    out = app.handlers["aggregate"](index="aella-ser-*", field="timestamp", agg="date_histogram", interval="0h")
    assert out["error"] == "guardrail"
