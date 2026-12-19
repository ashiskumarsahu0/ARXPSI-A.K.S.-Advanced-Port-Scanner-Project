
import pytest

from security.auth import (
    hash_password,
    verify_password,
    validate_password_strength
)

from security.access_control import has_permission


def test_password_hashing():
    password = "ARXPSI_Secure@2026"

    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)


def test_wrong_password():
    hashed = hash_password("ARXPSI_Secure@2026")

    assert not verify_password("WrongPassword@2026", hashed)


def test_different_salts():
    password = "ARXPSI_Secure@2026"

    hash_one = hash_password(password)
    hash_two = hash_password(password)

    assert hash_one != hash_two
    assert verify_password(password, hash_one)
    assert verify_password(password, hash_two)


def test_password_strength():
    valid, _ = validate_password_strength(
        "ARXPSI_Secure@2026"
    )

    assert valid


def test_short_password():
    valid, message = validate_password_strength("We@12")
    assert not valid


def test_admin_permissions():
    user = {"role": "ADMIN"}

    assert has_permission(user, "manage_users")
    assert has_permission(user, "run_scan")


def test_analyst_permissions():
    user = {"role": "ANALYST"}

    assert has_permission(user, "run_scan")
    assert not has_permission(user, "manage_users")


def test_viewer_permissions():
    user = {"role": "VIEWER"}

    assert has_permission(user, "view_dashboard")
    assert not has_permission(user, "run_scan")


def test_unknown_role():
    user = {"role": "UNKNOWN"}

    assert not has_permission(user, "manage_users")


def test_invalid_user():
    assert not has_permission(None, "view_dashboard")
