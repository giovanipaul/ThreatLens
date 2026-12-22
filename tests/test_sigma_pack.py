"""Validate Sigma correlation structure and ThreatLens runtime defaults."""

import os
import re
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest
import yaml

from app.config import DetectionSettings
from app.models.security_alert import AlertType

SIGMA_DIR = Path(__file__).resolve().parent.parent / "sigma"
FAILURE = "a4aa6cf7-fc26-47d8-84eb-6d7c750b1f76"
SUCCESS = "6880160c-f87b-4012-8b31-7a87e4a4a839"
ATTEMPT = "be5c723c-55c4-4d5e-bad8-92d259fffd23"
EXPECTED_RULES = {
    AlertType.BRUTE_FORCE: ("brute_force.yml", "attack.t1110.001"),
    AlertType.PASSWORD_SPRAYING: ("password_spraying.yml", "attack.t1110.003"),
    AlertType.CREDENTIAL_STUFFING: ("credential_stuffing.yml", "attack.t1110.004"),
    AlertType.SUCCESS_AFTER_FAILURES: ("success_after_failures.yml", None),
}
EVENT_FILES = {"ssh_failure_event.yml", "ssh_success_event.yml", "ssh_auth_attempt_event.yml"}


def load_rule(filename: str) -> dict:
    with (SIGMA_DIR / filename).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def seconds(timespan: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]*)(s|m|h|d)", timespan)
    assert match, timespan
    return int(match.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]


@pytest.fixture
def settings() -> DetectionSettings:
    with patch.dict(os.environ, {}, clear=True):
        return DetectionSettings.from_environment()


def test_pack_structure_and_references() -> None:
    files = {path.name for path in SIGMA_DIR.glob("*.yml")}
    assert files == EVENT_FILES | {name for name, _ in EXPECTED_RULES.values()}
    assert len(EXPECTED_RULES) == len(AlertType)
    rules = {name: load_rule(name) for name in files}
    ids = set()
    names = set()
    for filename, rule in rules.items():
        assert {"title", "id", "status", "description", "author", "date", "level", "tags"} <= rule.keys()
        UUID(str(rule["id"]))
        assert rule["id"] not in ids
        ids.add(rule["id"])
        if "name" in rule:
            assert rule["name"] not in names
            names.add(rule["name"])
        assert len(rule["tags"]) == len(set(rule["tags"]))
        assert {"attack.credential-access", "attack.t1110"} <= set(rule["tags"])
        if filename in EVENT_FILES:
            assert "correlation" not in rule
            assert rule["logsource"] == {"product": "linux", "service": "sshd"}
            assert rule["detection"]["condition"] == "selection"
            assert rule["detection"]["selection"]
        else:
            assert "detection" not in rule and "logsource" not in rule
            correlation = rule["correlation"]
            assert correlation["rules"]
            assert correlation["group-by"]
            seconds(correlation["timespan"])
    for filename, technique in EXPECTED_RULES.values():
        rule = rules[filename]
        expected_tags = {"attack.credential-access", "attack.t1110"}
        if technique:
            expected_tags.add(technique)
        assert set(rule["tags"]) == expected_tags
        assert any("attack.mitre.org/techniques/T1110" in ref for ref in rule["references"])
        for reference in rule["correlation"]["rules"]:
            assert reference in ids or reference in names, (filename, reference)


def test_pysigma_pack_validation() -> None:
    # Probe the submodule, not "sigma": this repo's sigma/ rules directory is
    # itself importable as a namespace package, so importorskip("sigma")
    # succeeds in CI (no pySigma) and the imports below then fail.
    pytest.importorskip("sigma.collection", reason="pySigma not installed; optional Sigma pack validation")
    from sigma.collection import SigmaCollection
    from sigma.correlations import SigmaCorrelationRule
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.validation import SigmaValidator

    collection = SigmaCollection.load_ruleset([SIGMA_DIR], collect_errors=True, resolve_references=False)
    assert not collection.errors
    collection.resolve_rule_references()
    correlations = [rule for rule in collection.rules if isinstance(rule, SigmaCorrelationRule)]
    assert len(correlations) == len(EXPECTED_RULES)
    for rule in correlations:
        assert rule.referenced_rules
        assert all(any(ref.rule is candidate for candidate in collection.rules) for ref in rule.referenced_rules)

    validators = InstalledSigmaPlugins.autodiscover().validators
    core_validators = [validator for validator in validators.values() if validator.__module__.startswith("sigma.validators.core.")]
    assert core_validators
    issues = SigmaValidator(core_validators).validate_rules(iter(collection.rules))
    assert not issues, issues


def test_brute_force_defaults(settings: DetectionSettings) -> None:
    rule = load_rule("brute_force.yml")
    correlation = rule["correlation"]
    assert correlation == {"type": "event_count", "rules": [FAILURE], "group-by": ["src_ip"],
                           "timespan": "5m", "condition": {"gte": settings.brute_force_threshold}}
    assert seconds(correlation["timespan"]) == settings.brute_force_window_seconds
    assert rule["level"] == "medium"


def test_password_spray_defaults(settings: DetectionSettings) -> None:
    rule = load_rule("password_spraying.yml")
    correlation = rule["correlation"]
    assert correlation["type"] == "value_count"
    assert correlation["rules"] == [FAILURE]
    assert correlation["group-by"] == ["src_ip"]
    assert correlation["condition"] == {"field": "user", "gte": settings.password_spray_user_threshold}
    assert seconds(correlation["timespan"]) == settings.password_spray_window_seconds
    assert rule["level"] == "medium"


def test_credential_stuffing_defaults(settings: DetectionSettings) -> None:
    rule = load_rule("credential_stuffing.yml")
    correlation = rule["correlation"]
    assert correlation["type"] == "value_count"
    assert correlation["rules"] == [ATTEMPT]
    assert correlation["group-by"] == ["user"]
    assert correlation["condition"] == {"field": "src_ip", "gte": settings.credential_stuffing_ip_threshold}
    assert seconds(correlation["timespan"]) == settings.credential_stuffing_window_seconds
    assert rule["level"] == "medium"
    assert set(load_rule("ssh_auth_attempt_event.yml")["detection"]["selection"]["message|contains"]) == {"Failed password", "Accepted password"}


def test_success_after_failures_defaults(settings: DetectionSettings) -> None:
    rule = load_rule("success_after_failures.yml")
    correlation = rule["correlation"]
    assert correlation["type"] == "temporal_ordered"
    assert correlation["rules"] == [FAILURE, SUCCESS]
    assert correlation["group-by"] == ["src_ip"]
    assert "condition" not in correlation
    assert seconds(correlation["timespan"]) == settings.suspicious_success_window_seconds
    # Sigma's temporal rule does not encode the count; guard the documented default.
    assert settings.suspicious_success_failure_threshold == 3
    assert "3 failures" in rule["description"]
    assert "attack.t1078" not in rule["tags"]
    assert "T1078" in rule["description"]
    assert rule["level"] == "high"


def test_event_selections() -> None:
    for filename, expected in [("ssh_failure_event.yml", "Failed password"), ("ssh_success_event.yml", "Accepted password")]:
        assert load_rule(filename)["detection"]["selection"]["message|contains"] == expected
