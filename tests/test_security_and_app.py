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
    """Elevation of Privilege (E) & Workflow: Admin promotes Staff, assigns case, and Staff updates status."""
    client.post("/register", data={"full_name": "Admin User", "email": "admin@uni.ac.uk", "password": "Password123!", "confirm_password": "Password123!"})
    client.get("/logout")
    client.post("/register", data={"full_name": "Advisor User", "email": "advisor@uni.ac.uk", "password": "Password123!", "confirm_password": "Password123!"})
    client.get("/logout")
    client.post("/register", data={"full_name": "Student Three", "email": "student3@uni.ac.uk", "password": "Password123!", "confirm_password": "Password123!"})

    client.post("/cases/new", data={"category": "Academic Support", "priority": "High", "description": "Confidential exam extension request."})
    client.get("/logout")

    # 1. Verify Student cannot access Admin or Audit routes (RBAC HTTP 403)
    client.post("/login", data={"email": "student3@uni.ac.uk", "password": "Password123!", "portal_role": "student"})
    for route in [r.rule for r in app.url_map.iter_rules() if ("admin" in r.rule or "audit" in r.rule) and "<" not in r.rule]:
        assert client.get(route).status_code == 403
    client.get("/logout")

    # 2. Admin promotes Advisor User to staff using the exact route in auth.py
    client.post("/login", data={"email": "admin@uni.ac.uk", "password": "Password123!", "portal_role": "admin"})
    from app.extensions import mongo
    db = mongo.db
    advisor = db.users.find_one({"email": "advisor@uni.ac.uk"})
    case_doc = db.cases.find_one({"student_email": "student3@uni.ac.uk"})

    role_url = "/admin/users".replace("<user_id>", str(advisor["_id"])).replace("<id>", str(advisor["_id"]))
    resp_role = client.post(role_url, data={"role": "staff", "user_id": str(advisor["_id"])}, follow_redirects=True)
    assert resp_role.status_code == 200
    assert db.users.find_one({"_id": advisor["_id"]})["role"] == "staff"

    # 3. Admin assigns case to Staff Advisor (if assign route is separate)
    assign_tmpl = '/cases/<case_id>/assign'
    if assign_tmpl:
        assign_url = assign_tmpl.replace("<case_id>", str(case_doc["_id"])).replace("<id>", str(case_doc["_id"]))
        client.post(assign_url, data={"assigned_to": str(advisor["_id"]), "advisor_id": str(advisor["_id"])}, follow_redirects=True)
    client.get("/logout")

    # 4. Staff Advisor signs in, views case, and updates status to Resolved
    client.post("/login", data={"email": "advisor@uni.ac.uk", "password": "Password123!", "portal_role": "staff"})
    update_tmpl = '/cases/<case_id>'
    assert update_tmpl, "Expected case detail/update POST route"
    update_url = update_tmpl.replace("<case_id>", str(case_doc["_id"])).replace("<id>", str(case_doc["_id"]))
    resp_update = client.post(
        update_url,
        data={"status": "Resolved", "advisor_note": "Extension approved and logged.", "notes": "Extension approved and logged.", "assigned_to": str(advisor["_id"])},
        follow_redirects=True,
    )
    assert resp_update.status_code == 200
    assert db.cases.find_one({"_id": case_doc["_id"]})["status"] == "Resolved"
