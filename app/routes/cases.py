"""
Support Case Lifecycle, RBAC Administration and Security Audit Log Routes.

Security and STRIDE Alignment:
- Elevation of Privilege (E): @role_required decorators restrict route entry by role,
  while view_case() enforces object-level ownership checks to defeat IDOR (CWE-639).
- Information Disclosure (I): Decryption occurs solely inside SupportCase.format_case()
  after authorisation checks pass.
- Repudiation (R): Case creation, assignment, role changes, and blocked IDOR probes are
  recorded in the immutable audit_logs collection.
"""
from bson import ObjectId
from flask import Blueprint, render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user
from app.extensions import mongo
from app.models.case import SupportCase, SUPPORT_CATEGORIES, PRIORITY_LEVELS, VALID_STATUSES
from app.security import role_required, sanitize_string, log_security_event

cases_bp = Blueprint("cases", __name__)


@cases_bp.route("/dashboard")
@login_required
def dashboard():
    """Role-scoped dashboard displaying KPI metrics and authorised support cases."""
    cases = SupportCase.get_for_user(current_user)
    staff_members = list(mongo.db.users.find({"role": {"$in": ["staff", "admin"]}})) if current_user.role == "admin" else []
    stats = {
        "total": len(cases),
        "open": sum(1 for c in cases if c.get("status") in ("Open", "In Progress", "Awaiting Student")),
        "resolved": sum(1 for c in cases if c.get("status") in ("Resolved", "Closed")),
        "urgent": sum(1 for c in cases if c.get("priority") in ("High", "Urgent"))
    }
    return render_template("dashboard.html", cases=cases, staff_members=staff_members, stats=stats)


@cases_bp.route("/cases/new", methods=["GET", "POST"])
@login_required
@role_required("student")
def new_case():
    """Allow authenticated students to submit encrypted confidential support requests."""
    if request.method == "POST":
        category = sanitize_string(request.form.get("category", ""), 60)
        priority = sanitize_string(request.form.get("priority", "Medium"), 20)
        subject = sanitize_string(request.form.get("subject", ""), 150)
        description = sanitize_string(request.form.get("description", ""), 3000)

        if category not in SUPPORT_CATEGORIES or len(subject) < 4 or len(description) < 10:
            flash("Please complete all fields accurately (subject 4+ chars, description 10+ chars).", "danger")
            return render_template("new_case.html", categories=SUPPORT_CATEGORIES, priorities=PRIORITY_LEVELS)

        case_id = SupportCase.create_case(
            current_user.id,
            current_user.full_name,
            current_user.email,
            category,
            subject,
            description,
            student_number=getattr(current_user, "student_number", "N/A"),
            course=getattr(current_user, "course", "General Studies"),
            priority=priority
        )
        log_security_event("CASE_CREATED", current_user.email, f"Created encrypted case {case_id} ({category})")
        flash("Support request encrypted with AES-Fernet and submitted securely.", "success")
        return redirect(url_for("cases.dashboard"))
    return render_template("new_case.html", categories=SUPPORT_CATEGORIES, priorities=PRIORITY_LEVELS)


@cases_bp.route("/cases/<case_id>", methods=["GET", "POST"])
@login_required
def view_case(case_id):
    """Display decrypted case details after strict object-level ownership/RBAC verification."""
    case = SupportCase.get_by_id(case_id)
    if not case:
        abort(404)

    # Object-Level Access Control (Prevents Insecure Direct Object Reference - CWE-639)
    is_owner = current_user.role == "student" and case["student_id"] == current_user.id
    is_staff = current_user.role == "staff" and case.get("assigned_staff_id") == current_user.id
    if not (is_owner or is_staff or current_user.role == "admin"):
        log_security_event("IDOR_BLOCKED", current_user.email, f"Blocked unauthorised access attempt to case {case_id}")
        abort(403)

    if request.method == "POST" and current_user.role in ("staff", "admin"):
        new_status = sanitize_string(request.form.get("status", ""), 40)
        note_text = sanitize_string(request.form.get("internal_note", ""), 2000)
        if new_status in VALID_STATUSES:
            SupportCase.update_status(case_id, new_status)
            log_security_event("CASE_STATUS_UPDATED", current_user.email, f"Case {case_id} set to {new_status}")
        if len(note_text) > 0:
            SupportCase.add_staff_note(case_id, current_user.full_name, current_user.role, note_text)
            log_security_event("STAFF_NOTE_ADDED", current_user.email, f"Encrypted note added to case {case_id}")
        flash("Case updated and encrypted audit trail recorded.", "success")
        return redirect(url_for("cases.view_case", case_id=case_id))

    return render_template("case_detail.html", case=case, statuses=VALID_STATUSES)


@cases_bp.route("/cases/<case_id>/assign", methods=["POST"])
@login_required
@role_required("admin")
def assign_case(case_id):
    """Allow Administrators to assign cases to vetted Support Staff or Admins."""
    staff_id = sanitize_string(request.form.get("staff_id", ""), 40)
    try:
        staff_doc = mongo.db.users.find_one({"_id": ObjectId(staff_id), "role": {"$in": ["staff", "admin"]}})
    except Exception:
        staff_doc = None
    if staff_doc:
        SupportCase.assign_staff(case_id, staff_id, staff_doc["full_name"])
        log_security_event("CASE_ASSIGNED", current_user.email, f"Assigned case {case_id} to {staff_doc['email']}")
        flash(f"Case assigned to {staff_doc['full_name']}.", "success")
    return redirect(url_for("cases.dashboard"))


@cases_bp.route("/admin/users", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_users():
    """Administrator user directory for Role-Based Access Control (RBAC) provisioning."""
    if request.method == "POST":
        target_id = sanitize_string(request.form.get("user_id", ""), 40)
        new_role = sanitize_string(request.form.get("role", ""), 20)
        if new_role in ("student", "staff", "admin"):
            mongo.db.users.update_one({"_id": ObjectId(target_id)}, {"$set": {"role": new_role}})
            log_security_event("ROLE_UPDATED", current_user.email, f"Updated user {target_id} role to {new_role}")
            flash("User role updated successfully.", "success")
        return redirect(url_for("cases.admin_users"))
    return render_template("admin_users.html", users=list(mongo.db.users.find()))


@cases_bp.route("/admin/audit-logs")
@login_required
@role_required("admin")
def audit_logs():
    """Non-repudiation security audit trail visible strictly to Administrators."""
    return render_template("audit_logs.html", logs=list(mongo.db.audit_logs.find().sort("timestamp", -1).limit(100)))
