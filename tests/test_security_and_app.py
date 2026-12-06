from app.security import encrypt_text, decrypt_text, is_strong_password, sanitize_string
from app.extensions import mongo
from app.models.user import User


def test_fernet_encryption_roundtrip(app):
    """Unit Test 1: Verify sensitive data is encrypted at rest and decrypted accurately."""
    sensitive = "Student hardship fund application details"
    cipher = encrypt_text(sensitive)
    assert cipher != sensitive
    assert decrypt_text(cipher) == sensitive


def test_password_complexity_validation():
    """Unit Test 2: Verify weak passwords are rejected and strong passwords accepted."""
    assert not is_strong_password("weak123")
    assert not is_strong_password("NoSymbol123")
    assert is_strong_password("StrongPass@2026")


def test_nosql_injection_sanitisation():
    """Unit Test 3: Non-string dict payloads are stripped to empty string."""
    assert sanitize_string({"$ne": ""}) == ""
    assert sanitize_string("  hello  ", max_length=3) == "hel"


def test_registration_and_login_flow(client):
    """Integration Test 1: Register admin & student, verify least privilege, and test login."""
    r1 = client.post("/register", data={"full_name": "Admin User", "email": "admin@uni.ac.uk", "password": "AdminPass@2026", "confirm_password": "AdminPass@2026"}, follow_redirects=True)
    assert b"Registration successful" in r1.data
    r2 = client.post("/register", data={"full_name": "Student One", "email": "student1@uni.ac.uk", "password": "StudPass@2026", "confirm_password": "StudPass@2026"}, follow_redirects=True)
    assert User.find_by_email("student1@uni.ac.uk").role == "student"


def test_brute_force_account_lockout(client):
    """Integration Test 2: Account locks after 5 failed login attempts."""
    User.create_user("Test User", "test@uni.ac.uk", "ValidPass@2026")
    for _ in range(5):
        client.post("/login", data={"email": "test@uni.ac.uk", "password": "WrongPass1"})
    res = client.post("/login", data={"email": "test@uni.ac.uk", "password": "ValidPass@2026"}, follow_redirects=True)
    assert b"Account temporarily locked" in res.data


def test_end_to_end_case_workflow_and_idor_block(client):
    """E2E Test: Student creates encrypted case; second student is blocked by IDOR guard (403)."""
    User.create_user("Student A", "sa@uni.ac.uk", "PassA12345!", role="student")
    User.create_user("Student B", "sb@uni.ac.uk", "PassB12345!", role="student")
    client.post("/login", data={"email": "sa@uni.ac.uk", "password": "PassA12345!"})
    client.post("/cases/new", data={"category": "Wellbeing Support", "subject": "Exam stress support", "description": "Confidential wellbeing disclosure for testing."}, follow_redirects=True)
    raw_case = mongo.db.cases.find_one({"student_email": "sa@uni.ac.uk"})
    assert raw_case is not None
    assert "Confidential wellbeing" not in raw_case["encrypted_description"]
    case_id = str(raw_case["_id"])
    client.get("/logout")
    client.post("/login", data={"email": "sb@uni.ac.uk", "password": "PassB12345!"})
    resp = client.get(f"/cases/{case_id}")
    assert resp.status_code == 403


def test_csrf_rejection_when_enabled(app):
    """Tampering (T): POST requests without a valid CSRF token must be rejected with HTTP 400."""
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    resp = client.post(
        "/login",
        data={"email": "student1@uni.ac.uk", "password": "Password123!", "portal_role": "student"},
    )
    app.config["WTF_CSRF_ENABLED"] = False
    assert resp.status_code == 400


def test_admin_role_promotion_and_staff_case_status_update(app, client):
    """Test admin permissions, staff assignment and case status updates."""

    # Create the first account as admin, followed by advisor and student.
    client.post("/register", data={
        "full_name": "Admin User",
        "email": "admin@uni.ac.uk",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    client.get("/logout")

    client.post("/register", data={
        "full_name": "Advisor User",
        "email": "advisor@uni.ac.uk",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    client.get("/logout")

    client.post("/register", data={
        "full_name": "Student Three",
        "email": "student3@uni.ac.uk",
        "password": "Password123!",
        "confirm_password": "Password123!"
    })
    client.get("/logout")

    # Log in as the student before creating a support case.
    client.post("/login", data={
        "email": "student3@uni.ac.uk",
        "password": "Password123!"
    })

    create_response = client.post("/cases/new", data={
        "category": "Wellbeing Support",
        "priority": "High",
        "subject": "Exam Extension Request",
        "description": "Confidential exam extension request for testing."
    }, follow_redirects=True)

    assert create_response.status_code == 200

    client.get("/logout")

    from app.extensions import mongo
    db = mongo.db

    advisor = db.users.find_one({"email": "advisor@uni.ac.uk"})
    student = db.users.find_one({"email": "student3@uni.ac.uk"})

    assert advisor is not None
    assert student is not None

    case_doc = db.cases.find_one({"student_id": str(student["_id"])})
    assert case_doc is not None

    # A student must not access administrator routes.
    client.post("/login", data={
        "email": "student3@uni.ac.uk",
        "password": "Password123!"
    })

    admin_routes = [
        route.rule for route in app.url_map.iter_rules()
        if ("admin" in route.rule or "audit" in route.rule)
        and "<" not in route.rule
    ]

    for route in admin_routes:
        assert client.get(route).status_code == 403

    client.get("/logout")

    # Admin promotes the advisor to staff.
    client.post("/login", data={
        "email": "admin@uni.ac.uk",
        "password": "Password123!"
    })

    role_response = client.post("/admin/users", data={
        "role": "staff",
        "user_id": str(advisor["_id"])
    }, follow_redirects=True)

    assert role_response.status_code == 200

    advisor = db.users.find_one({"email": "advisor@uni.ac.uk"})
    assert advisor["role"] == "staff"

    # Admin assigns the case using the field expected by the route.
    assign_url = f"/cases/{case_doc['_id']}/assign"

    client.post(assign_url, data={
        "staff_id": str(advisor["_id"])
    }, follow_redirects=True)

    updated_case = db.cases.find_one({"_id": case_doc["_id"]})
    assert updated_case["assigned_staff_id"] == str(advisor["_id"])

    client.get("/logout")

    # Assigned staff member updates the case status.
    client.post("/login", data={
        "email": "advisor@uni.ac.uk",
        "password": "Password123!"
    })

    update_url = f"/cases/{case_doc['_id']}"

    update_response = client.post(update_url, data={
        "status": "Resolved",
        "internal_note": "Extension approved and logged."
    }, follow_redirects=True)

    assert update_response.status_code == 200

    updated_case = db.cases.find_one({"_id": case_doc["_id"]})
    assert updated_case["status"] == "Resolved"
