from datetime import date

import pytest

from access_lifecycle.roster import RosterError, load_roster, parse_roster

from .helpers import ROLES, person, write_roster


def problems_of(data) -> list[str]:
    with pytest.raises(RosterError) as info:
        parse_roster(data)
    return info.value.problems


def test_valid_roster_loads_from_yaml(tmp_path):
    path = write_roster(tmp_path, person("ana.rivera", start=date(2025, 2, 3), end=date(2026, 1, 31)))
    roster = load_roster(path)
    assert [p.username for p in roster.people] == ["ana.rivera"]
    assert roster.people[0].start_date == date(2025, 2, 3)
    assert roster.people[0].end_date == date(2026, 1, 31)
    assert roster.groups_for("engineer") == ("staff", "engineering")


def test_example_roster_in_repo_is_valid():
    roster = load_roster("roster.example.yaml")
    assert len(roster.people) == 3


def test_duplicate_username_is_rejected_case_insensitively():
    problems = problems_of({"roles": ROLES, "people": [person("ana"), person("ANA", email="b@x.io")]})
    assert any("duplicates the username" in p for p in problems)


def test_duplicate_email_is_rejected():
    problems = problems_of({"roles": ROLES, "people": [
        person("ana", email="same@example.com"), person("bob", email="same@example.com")]})
    assert any("duplicates the email" in p for p in problems)


def test_unknown_role_is_rejected():
    problems = problems_of({"roles": ROLES, "people": [person("ana", role="wizard")]})
    assert problems == ["people[1] (ana) has unknown role 'wizard'"]


def test_end_date_before_start_date_is_rejected():
    problems = problems_of({"roles": ROLES, "people": [
        person("ana", start=date(2026, 3, 1), end=date(2026, 2, 1))]})
    assert problems == ["people[1] (ana) end_date 2026-02-01 is before start_date 2026-03-01"]


def test_missing_fields_and_unknown_keys_are_reported_together():
    entry = person("ana")
    del entry["ticket"]
    entry["end_dat"] = "2026-01-01"
    problems = problems_of({"roles": ROLES, "people": [entry]})
    assert "people[1] (ana) is missing: ticket" in problems
    assert "people[1] (ana) has unknown keys: end_dat" in problems


def test_bad_dates_and_bad_names_are_rejected():
    problems = problems_of({"roles": ROLES, "people": [
        person("ana rivera", start_date="next monday")]})
    assert any("invalid IAM user name" in p for p in problems)
    assert any("start_date is not a date" in p for p in problems)


def test_role_without_groups_is_rejected():
    problems = problems_of({"roles": {"engineer": []}, "people": []})
    assert problems == ["role 'engineer' must list at least one IAM group"]


def test_values_that_cannot_be_tags_are_rejected():
    problems = problems_of({"roles": ROLES, "people": [person("ana", ticket="IT#1")]})
    assert problems == ["people[1] (ana) ticket has characters IAM does not accept in a tag value"]


def test_unreadable_or_invalid_yaml_gives_a_roster_error(tmp_path):
    with pytest.raises(RosterError):
        load_roster(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("roles: [unclosed", encoding="utf-8")
    with pytest.raises(RosterError):
        load_roster(bad)


def test_person_dates():
    roster = parse_roster({"roles": ROLES, "people": [
        person("ana", start=date(2026, 1, 1), end=date(2026, 6, 30))]})
    ana = roster.people[0]
    assert not ana.is_active(date(2025, 12, 31))
    assert ana.is_active(date(2026, 1, 1))
    assert ana.is_active(date(2026, 6, 29))
    assert ana.has_ended(date(2026, 6, 30))  # access stops on the end date
