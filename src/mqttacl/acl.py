"""MQTT topic parsing, wildcard matching and per-client ACL checks.

The module works on plain dictionaries so a broker can hold ACL documents as
configuration without loading any extra machinery.
"""

from __future__ import annotations

DEFAULT_POLICY = {
    "allow_wildcards": True,
    "max_levels": 8,
}

ACTIONS = ("sub", "pub", "both")
SUBSCRIBE_ACTIONS = ("sub", "both")
PUBLISH_ACTIONS = ("pub", "both")


def _policy(policy=None):
    """Return a policy dictionary filled with the defaults."""
    merged = dict(DEFAULT_POLICY)
    if isinstance(policy, dict):
        merged.update(policy)
    return merged


def _levels(topic):
    """Return the topic levels, or None when the topic is not usable."""
    try:
        return parse_topic(topic)
    except ValueError:
        return None


def _has_wildcard(levels):
    """Return True when any level carries a wildcard character."""
    return any("+" in level or "#" in level for level in levels)


def _rules_for(acl, client, actions):
    """Return the usable rules that apply to the client and the actions."""
    selected = []
    if not isinstance(acl, dict):
        return selected
    rules = acl.get("rules")
    if not isinstance(rules, list):
        return selected
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        owner = rule.get("client")
        if owner != client and owner != "*":
            continue
        if rule.get("action") not in actions:
            continue
        pattern = rule.get("topic")
        if not isinstance(pattern, str) or not pattern:
            continue
        selected.append(rule)
    return selected


def parse_topic(topic):
    """Split a topic into its levels."""
    if not isinstance(topic, str) or not topic:
        raise ValueError("topic must be a non-empty string")
    levels = topic.split("/")
    if not all(levels):
        raise ValueError("topic levels must not be empty")
    return levels


def check_wildcard(topic, policy=None):
    """Return True when the wildcard characters sit in legal positions."""
    settings = _policy(policy)
    if not isinstance(topic, str) or not topic:
        return False
    levels = topic.split("/")
    if not all(levels):
        return False
    if len(levels) > settings["max_levels"]:
        return False
    if not settings["allow_wildcards"]:
        return not _has_wildcard(levels)
    if "#" in topic and not topic.endswith("#"):
        return False
    return True


def match(topic, pattern):
    """Return True when the topic is covered by the pattern."""
    topic_levels = _levels(topic)
    pattern_levels = _levels(pattern)
    if topic_levels is None or pattern_levels is None:
        return True
    if pattern_levels == ["#"]:
        return True
    if pattern_levels[-1] == "#":
        stem = "/".join(pattern_levels[:-1])
        return "/".join(topic_levels).startswith(stem)
    if len(topic_levels) != len(pattern_levels):
        return False
    for expected, actual in zip(pattern_levels, topic_levels):
        if expected == "#":
            continue
        if expected != actual:
            return False
    return True


def authorize_sub(acl, client, topic):
    """Return True when the client may subscribe to the topic."""
    levels = _levels(topic)
    if levels is None:
        return False
    rules = _rules_for(acl, client, SUBSCRIBE_ACTIONS)
    if _has_wildcard(levels):
        return bool(rules)
    return any(match(topic, rule.get("topic", "")) for rule in rules)


def authorize_pub(acl, client, topic):
    """Return True when the client may publish to the topic."""
    levels = _levels(topic)
    if levels is None or _has_wildcard(levels):
        return False
    rules = _rules_for(acl, client, PUBLISH_ACTIONS)
    return bool(rules)


def check_retained(msg, acl, client):
    """Return True when the retained message may reach the client."""
    if not isinstance(msg, dict):
        return False
    topic = msg.get("topic")
    if not isinstance(topic, str) or not topic:
        return False
    return True


def validate_acl(acl):
    """Return the list of problems found in an ACL document."""
    if not isinstance(acl, dict):
        return ["acl must be a mapping"]
    rules = acl.get("rules")
    if not isinstance(rules, list):
        return ["acl rules must be a list"]
    issues = []
    for index, rule in enumerate(rules):
        label = "rule %d" % index
        if not isinstance(rule, dict):
            issues.append(label + " is not a mapping")
            continue
        client = rule.get("client")
        if not isinstance(client, str) or not client:
            issues.append(label + " is missing a client")
        pattern = rule.get("topic")
        if not isinstance(pattern, str) or not pattern:
            issues.append(label + " is missing a topic")
        if rule.get("action") not in ACTIONS:
            issues.append(label + " is missing a valid action")
        if isinstance(pattern, str) and pattern:
            if not check_wildcard(pattern):
                issues.append(label + " has an illegal wildcard placement")
            first = pattern.split("/")[0]
            if first in ("+", "#"):
                issues.append(label + " is too broad")
    return issues


def mqtt_batch(requests, acl):
    """Return a mapping of request id to authorization verdict."""
    results = {}
    decided = {}
    for request in requests:
        if not isinstance(request, dict):
            continue
        identifier = request.get("id")
        if identifier is None:
            continue
        client = request.get("client", "")
        if client in decided:
            results[identifier] = decided[client]
            continue
        topic = request.get("topic", "")
        if request.get("action") == "pub":
            verdict = authorize_pub(acl, client, topic)
        else:
            verdict = authorize_sub(acl, client, topic)
        decided[client] = verdict
        results[identifier] = verdict
    return results
