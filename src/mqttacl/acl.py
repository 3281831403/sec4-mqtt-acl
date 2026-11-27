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

SINGLE_WILDCARD = "+"
MULTI_WILDCARD = "#"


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
    """Return True when a level is exactly a wildcard token."""
    return any(level in (SINGLE_WILDCARD, MULTI_WILDCARD) for level in levels)


def _contains_wildcard(levels):
    """Return True when any level carries a wildcard character."""
    return any(
        SINGLE_WILDCARD in level or MULTI_WILDCARD in level for level in levels
    )


def _valid_pattern_levels(levels):
    """Return True when wildcards occupy whole levels in legal positions."""
    for index, level in enumerate(levels):
        if level == MULTI_WILDCARD:
            if index != len(levels) - 1:
                return False
        elif level == SINGLE_WILDCARD:
            continue
        elif SINGLE_WILDCARD in level or MULTI_WILDCARD in level:
            return False
    return True


def _pattern_levels(pattern):
    """Return the validated pattern levels, or None when the pattern is bad."""
    levels = _levels(pattern)
    if levels is None or not _valid_pattern_levels(levels):
        return None
    return levels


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
    """Split a topic into its lower-case levels."""
    if not isinstance(topic, str) or not topic:
        raise ValueError("topic must be a non-empty string")
    levels = topic.split("/")
    if not all(levels):
        raise ValueError("topic levels must not be empty")
    return [level.lower() for level in levels]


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
    if not _valid_pattern_levels(levels):
        return False
    if not settings["allow_wildcards"] and _has_wildcard(levels):
        return False
    return True


def _match_levels(topic_levels, pattern_levels):
    """Match concrete topic levels against validated pattern levels."""
    for index, expected in enumerate(pattern_levels):
        if expected == MULTI_WILDCARD:
            # A trailing multi-level wildcard covers zero or more levels.
            return True
        if index >= len(topic_levels):
            return False
        if expected == SINGLE_WILDCARD:
            # A single-level wildcard covers exactly one level.
            continue
        if expected != topic_levels[index]:
            return False
    return len(topic_levels) == len(pattern_levels)


def match(topic, pattern):
    """Return True when the topic is covered by the pattern."""
    topic_levels = _levels(topic)
    pattern_levels = _pattern_levels(pattern)
    if topic_levels is None or pattern_levels is None:
        return False
    return _match_levels(topic_levels, pattern_levels)


def _covers(pattern_levels, request_levels):
    """Return True when the authorized pattern covers the subscription."""
    index = 0
    for requested in request_levels:
        if index >= len(pattern_levels):
            return False
        expected = pattern_levels[index]
        if expected == MULTI_WILDCARD:
            # A trailing multi-level wildcard covers any remaining levels.
            return True
        if requested == MULTI_WILDCARD:
            # Only a multi-level wildcard can cover arbitrary levels.
            return False
        if requested == SINGLE_WILDCARD:
            # A single-level request needs a wildcard on the rule as well.
            if expected != SINGLE_WILDCARD:
                return False
            index += 1
            continue
        if expected == SINGLE_WILDCARD:
            index += 1
            continue
        if expected != requested:
            return False
        index += 1
    if index == len(pattern_levels):
        return True
    # The remaining pattern may only be a trailing multi-level wildcard,
    # which also covers zero levels.
    return (
        len(pattern_levels) - index == 1
        and pattern_levels[index] == MULTI_WILDCARD
    )


def authorize_sub(acl, client, topic):
    """Return True when the client may subscribe to the topic."""
    levels = _levels(topic)
    if levels is None:
        return False
    rules = _rules_for(acl, client, SUBSCRIBE_ACTIONS)
    if _contains_wildcard(levels):
        # A wildcard request must be legal and covered by a matching rule.
        if not check_wildcard(topic):
            return False
        for rule in rules:
            pattern_levels = _pattern_levels(rule.get("topic", ""))
            if pattern_levels is None:
                continue
            if _covers(pattern_levels, levels):
                return True
        return False
    return any(match(topic, rule.get("topic", "")) for rule in rules)


def authorize_pub(acl, client, topic):
    """Return True when the client may publish to the topic."""
    levels = _levels(topic)
    if levels is None or _contains_wildcard(levels):
        return False
    rules = _rules_for(acl, client, PUBLISH_ACTIONS)
    return any(match(topic, rule.get("topic", "")) for rule in rules)


def check_retained(msg, acl, client):
    """Return True when the retained message may reach the client."""
    if not isinstance(msg, dict):
        return False
    topic = msg.get("topic")
    if not isinstance(topic, str) or not topic:
        return False
    # Retained messages share the subscription authorization; the retained
    # flag itself never adds any extra allowance.
    return authorize_sub(acl, client, topic)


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
            if first in (SINGLE_WILDCARD, MULTI_WILDCARD):
                issues.append(label + " is too broad")
    return issues


def mqtt_batch(requests, acl):
    """Return a mapping of request id to authorization verdict."""
    results = {}
    try:
        iterator = iter(requests)
    except TypeError:
        return results
    for request in iterator:
        if not isinstance(request, dict):
            continue
        identifier = request.get("id")
        if identifier is None:
            continue
        client = request.get("client", "")
        topic = request.get("topic", "")
        action = request.get("action")
        if action == "pub":
            verdict = authorize_pub(acl, client, topic)
        elif action == "sub":
            verdict = authorize_sub(acl, client, topic)
        else:
            verdict = False
        try:
            results[identifier] = bool(verdict)
        except TypeError:
            # An unhashable request id cannot be reported; skip only it.
            continue
    return results
