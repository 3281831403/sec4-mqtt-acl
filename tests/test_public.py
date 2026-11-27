"""Public acceptance tests for the MQTT ACL helpers."""

import pytest

from mqttacl import (
    DEFAULT_POLICY,
    authorize_sub,
    check_wildcard,
    match,
    mqtt_batch,
    parse_topic,
)

POLICY = dict(DEFAULT_POLICY)
ACL = {
    "rules": [
        {"client": "dev-1", "action": "sub", "topic": "tenant/dev-1/#"},
        {"client": "dev-1", "action": "pub", "topic": "tenant/dev-1/cmd"},
        {"client": "dev-2", "action": "both", "topic": "tenant/dev-2/#"},
    ]
}


def test_public_parse_topic_splits_and_normalizes_levels():
    assert parse_topic("tenant/dev-1/telemetry") == ["tenant", "dev-1", "telemetry"]
    assert parse_topic("Tenant/Dev-1/Telemetry") == ["tenant", "dev-1", "telemetry"]
    with pytest.raises(ValueError):
        parse_topic("tenant//telemetry")


def test_public_check_wildcard_rejects_mid_level_markers():
    assert check_wildcard("tenant/dev-1/#", POLICY) is True
    assert check_wildcard("tenant/+/telemetry", POLICY) is True
    assert check_wildcard("tenant/te+m/telemetry", POLICY) is False
    assert check_wildcard("tenant/a#", POLICY) is False


def test_public_match_respects_levels_and_single_level_wildcard():
    assert match("tenant/dev-1/telemetry", "tenant/+/telemetry") is True
    assert match("tenant/dev-1/x/telemetry", "tenant/+/telemetry") is False
    assert match("tenant/dev-1/x", "tenant/dev-1/#") is True


def test_public_authorize_sub_rejects_cross_tenant_wildcard():
    assert authorize_sub(ACL, "dev-1", "tenant/dev-1/telemetry") is True
    assert authorize_sub(ACL, "dev-1", "tenant/dev-2/telemetry") is False
    assert authorize_sub(ACL, "dev-1", "tenant/#") is False


def test_public_batch_keeps_requests_independent():
    requests = [
        {
            "id": "own",
            "client": "dev-1",
            "topic": "tenant/dev-1/telemetry",
            "action": "sub",
        },
        {
            "id": "foreign",
            "client": "dev-1",
            "topic": "tenant/dev-2/telemetry",
            "action": "sub",
        },
    ]
    result = mqtt_batch(requests, ACL)

    assert result["own"] is True
    assert result["foreign"] is False