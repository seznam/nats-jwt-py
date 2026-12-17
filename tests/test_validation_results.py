"""Validation issue descriptions and levels."""

import pytest

from nats_jwt.v2.validation import ValidationIssue, ValidationResults


def test_blocking_issues():
    results = ValidationResults()
    results.add("first")
    results.add("second", level="b")
    assert results.is_blocking()
    assert [str(issue) for issue in results.errors()] == ["first", "second"]
    assert not list(results.warnings())


def test_warnings_and_optional_time_checks():
    results = ValidationResults()
    warning = ValidationIssue("warning", False, False)
    results.add(warning)
    results.add("another warning", level="w")
    assert not results.is_blocking(include_time_checks=True)

    results.add("time check", level="tc")
    assert not results.is_blocking()
    assert results.is_blocking(include_time_checks=True)
    assert not list(results.errors())
    assert [str(issue) for issue in results.warnings()] == [
        "warning",
        "another warning",
        "time check",
    ]


def test_unknown_level():
    with pytest.raises(ValueError, match="Unknown validation level"):
        ValidationResults().add("description", level="unknown")
