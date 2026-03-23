"""
Tests for the multi-user support module.
Run with:  python test_multiuser.py
"""
import os
from user    import register_user, login_user, get_user, list_users
from session import create_session, get_session, destroy_session
from user_store import DB_PATH


def cleanup():
    """Remove test DB before each run for clean tests."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    print("[Setup] Clean slate — removed old users.db\n")


def test_register():
    print("── Test: register_user ──────────────────────")
    r = register_user("testuser", "password123")
    assert r["status"] == "ok",                "Registration should succeed"
    assert r["username"] == "testuser",        "Username should match"
    assert "user_id" in r,                     "Should return user_id"
    print("  PASS: user registered")

    # duplicate
    r2 = register_user("testuser", "password123")
    assert r2["status"] == "error",            "Duplicate username should fail"
    print("  PASS: duplicate username rejected")

    # short password
    r3 = register_user("newuser", "abc")
    assert r3["status"] == "error",            "Short password should fail"
    print("  PASS: short password rejected")


def test_login():
    print("\n── Test: login_user ─────────────────────────")
    register_user("loginuser", "securepass")

    good = login_user("loginuser", "securepass")
    assert good["status"] == "ok",             "Correct password should succeed"
    assert good["username"] == "loginuser",    "Username should match"
    print("  PASS: correct login")

    bad = login_user("loginuser", "wrongpass")
    assert bad["status"] == "error",           "Wrong password should fail"
    print("  PASS: wrong password rejected")

    missing = login_user("nobody", "pass")
    assert missing["status"] == "error",       "Unknown user should fail"
    print("  PASS: unknown user rejected")


def test_session():
    print("\n── Test: session management ─────────────────")
    register_user("sessionuser", "pass123456")
    login_result = login_user("sessionuser", "pass123456")
    token = create_session(login_result["user_id"], login_result["username"])

    # valid session
    session = get_session(token)
    assert session is not None,                "Session should be valid"
    assert session["username"] == "sessionuser"
    print("  PASS: valid session returned")

    # invalid token
    bad_session = get_session("fake_token_xyz")
    assert bad_session is None,                "Fake token should return None"
    print("  PASS: fake token rejected")

    # logout
    destroy_session(token)
    after_logout = get_session(token)
    assert after_logout is None,               "Session should be gone after logout"
    print("  PASS: logout destroys session")


def test_get_user():
    print("\n── Test: get_user ───────────────────────────")
    r = register_user("profileuser", "pass123456")
    profile = get_user(r["user_id"])
    assert profile is not None,                "Should find user by user_id"
    assert profile["username"] == "profileuser"
    print("  PASS: get_user works")

    missing = get_user("non-existent-uuid")
    assert missing is None,                    "Unknown user_id returns None"
    print("  PASS: unknown user_id returns None")


def test_list_users():
    print("\n── Test: list_users ─────────────────────────")
    register_user("alice2", "pass123456")
    register_user("bob2",   "pass123456")
    users = list_users()
    usernames = [u["username"] for u in users]
    assert "alice2" in usernames,              "alice2 should be in list"
    assert "bob2"   in usernames,              "bob2 should be in list"
    print(f"  PASS: {len(users)} users listed")


if __name__ == "__main__":
    cleanup()
    test_register()
    test_login()
    test_session()
    test_get_user()
    test_list_users()
    print("\n✅  All tests passed!")
