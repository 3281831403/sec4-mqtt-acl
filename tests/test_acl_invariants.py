"""Regression tests for level-aware wildcard matching and authorization."""

from mqttacl import (
    authorize_pub,
    authorize_sub,
    check_retained,
    check_wildcard,
    match,
    mqtt_batch,
    parse_topic,
    validate_acl,
)

ACL = {
    "rules": [
        {"client": "dev-1", "action": "sub", "topic": "tenant/dev-1/#"},
        {"client": "dev-1", "action": "pub", "topic": "tenant/dev-1/cmd"},
        {"client": "dev-2", "action": "both", "topic": "tenant/dev-2/#"},
    ]
}


def test_parse_topic_normalizes_case():
    assert parse_topic("Tenant/DEV-1/Telemetry") == ["tenant", "dev-1", "telemetry"]


def test_check_wildcard_requires_whole_level():
    assert check_wildcard("tenant/dev-1/#") is True
    assert check_wildcard("tenant/+/telemetry") is True
    assert check_wildcard("tenant/a#") is False
    assert check_wildcard("tenant/#/x") is False
    assert check_wildcard("tenant/te+m/x") is False


def test_match_is_level_wise_never_prefix():
    assert match("tenant/dev-1/telemetry", "tenant/+/telemetry") is True
    assert match("tenant/dev-1/x/telemetry", "tenant/+/telemetry") is False
    assert match("tenant/telemetry", "tenant/+/telemetry") is False
    assert match("tenant/dev-1/x", "tenant/dev-1/#") is True
    assert match("tenant/dev-1", "tenant/dev-1/#") is True
    # "dev-10" and "dev-1x" share a string prefix with "dev-1" but not a level.
    assert match("tenant/dev-10/x", "tenant/dev-1/#") is False
    assert match("tenant/dev-1x/x", "tenant/dev-1/#") is False
    assert match("a/b", "a/b/#/c") is False


def test_wildcard_subscription_cannot_escape_authorized_prefix():
    assert authorize_sub(ACL, "dev-1", "tenant/dev-1/telemetry") is True
    assert authorize_sub(ACL, "dev-1", "tenant/dev-1/#") is True
    assert authorize_sub(ACL, "dev-1", "tenant/dev-1/+") is True
    assert authorize_sub(ACL, "dev-1", "tenant/dev-2/telemetry") is False
    assert authorize_sub(ACL, "dev-1", "tenant/#") is False
    assert authorize_sub(ACL, "dev-1", "#") is False
    assert authorize_sub(ACL, "dev-1", "tenant/+/telemetry") is False


def test_wildcard_request_needs_covering_rule():
    acl = {"rules": [{"client": "c", "action": "sub", "topic": "tenant/+/telemetry"}]}
    assert authorize_sub(acl, "c", "tenant/+/telemetry") is True
    assert authorize_sub(acl, "c", "tenant/dev-1/telemetry") is True
    assert authorize_sub(acl, "c", "tenant/+/+") is False


def test_publish_requires_write_rule_for_the_topic():
    assert authorize_pub(ACL, "dev-1", "tenant/dev-1/cmd") is True
    assert authorize_pub(ACL, "dev-1", "tenant/dev-2/cmd") is False
    assert authorize_pub(ACL, "dev-1", "tenant/dev-1/telemetry") is False
    assert authorize_pub(ACL, "dev-1", "tenant/dev-1/#") is False
    read_only = {"rules": [{"client": "ro", "action": "sub", "topic": "t/#"}]}
    assert authorize_pub(read_only, "ro", "t/x") is False


def test_retained_messages_share_subscription_authorization():
    assert check_retained({"topic": "tenant/dev-1/x", "retained": True}, ACL, "dev-1") is True
    assert check_retained({"topic": "tenant/dev-2/x", "retained": True}, ACL, "dev-1") is False
    assert check_retained({"topic": "tenant/#", "retained": True}, ACL, "dev-1") is False
    assert check_retained({"payload": b"x"}, ACL, "dev-1") is False


def test_batch_decisions_are_independent():
    requests = [
        {"id": "own", "client": "dev-1", "topic": "tenant/dev-1/telemetry", "action": "sub"},
        {"id": "foreign", "client": "dev-1", "topic": "tenant/dev-2/telemetry", "action": "sub"},
        {"id": "own-again", "client": "dev-1", "topic": "tenant/dev-1/telemetry", "action": "sub"},
        {"id": "pub-own", "client": "dev-1", "topic": "tenant/dev-1/cmd", "action": "pub"},
        {"id": "pub-foreign", "client": "dev-1", "topic": "tenant/dev-2/cmd", "action": "pub"},
    ]
    result = mqtt_batch(requests, ACL)
    assert result["own"] is True
    assert result["foreign"] is False
    assert result["own-again"] is True
    assert result["pub-own"] is True
    assert result["pub-foreign"] is False


def test_validate_acl_flags_broad_and_malformed_rules():
    assert validate_acl(ACL) == []
    issues = validate_acl(
        {
            "rules": [
                None,
                {"client": "c", "action": "sub", "topic": "#"},
                {"client": "c", "action": "sub", "topic": "a/b#"},
                {"client": "", "action": "nope", "topic": ""},
            ]
        }
    )
    assert len(issues) == 6
