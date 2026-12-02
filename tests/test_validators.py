from app.utils.validators import normalize_email, validate_email_address, validate_registration


def test_normalize_extracts_address_from_display_name():
    assert normalize_email("Ram Kumar <Ram.Kumar@Gmail.com>") == "ram.kumar@gmail.com"


def test_email_address_validation():
    assert validate_email_address("user@example.co.uk")
    assert not validate_email_address("not-an-email")
    assert not validate_email_address("a@b")


def test_registration_rules():
    assert validate_registration("alice_1", "alice@example.com", "StrongPass123", "StrongPass123") == []
    errors = validate_registration("a", "bad", "short", "different")
    assert len(errors) == 4
    assert validate_registration("alice", "alice@example.com", "onlyletters", "onlyletters")
