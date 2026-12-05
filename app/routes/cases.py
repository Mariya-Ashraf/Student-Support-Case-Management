from bson import ObjectId
from flask import Blueprint, render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user
from app.extensions import mongo
from app.models.case import SupportCase, SUPPORT_CATEGORIES, VALID_STATUSES
from app.security import role_required, sanitize_string, log_security_event

cases_bp = Blueprint("cases", __name__)

@cases_bp.route("/")
@login_required
def dashboard():
    cases = SupportCase.get_for_user(current_user)
    staff_members = list(mongo.db.users.find({"role": {"$in": ["staff", "admin"]}})) if current_user.role == "admin" else []
    return render_template("dashboard.html", cases=cases, staff_members=staff_members)

@cases_bp.route("/cases/new", methods=["GET", "POST"])
@login_required
@role_required("student")
def new_case():
    if request.method == "POST":
        category = sanitize_string(request.form.get("category", ""), 60)
        subject = sanitize_string(request.form.get("subject", ""), 150)
        description = sanitize_string(request.form.get("description", ""), 3000)
        if category not in SUPPORT_CATEGORIES or len(subject) < 4 or len(description) < 10:
            flash("Please complete all fields accurately.", "danger")
            return render_template("new_case.html", categories=SUPPORT_CATEGORIES)
        case_id = SupportCase.create_case(current_user.id, current_user.full_name, current_user.email, category, subject, description)
        log_security_event("CASE_CREATED", current_user.email, f"Created case {case_id}")
        flash("Support request encrypted and submitted.", "success")
        return redirect(url_for("cases.dashboard"))
    return render_template("new_case.html", categories=SUPPORT_CATEGORIES)

@cases_bp.route("/cases/<case_id>", methods=["GET", "POST"])
@login_required
def view_case(case_id):
    case = SupportCase.get_by_id(case_id)
    if not case:
        abort(404)
    is_owner = current_user.role == "student" and case["student_id"] == current_user.id
    is_staff = current_user.role == "staff" and case.get("assigned_staff_id") == current_user.id
    if not (is_owner or is_staff or current_user.role == "admin"):
        log_security_event("IDOR_BLOCKED", current_user.email, f"Blocked access to {case_id}")
        abort(403)
    if request.method == "POST" and current_user.role in ("staff", "admin"):
        new_status = sanitize_string(request.form.get("status", ""), 40)
        note_text = sanitize_string(request.form.get("internal_note", ""), 2000)
        if new_status in VALID_STATUSES:
            SupportCase.update_status(case_id, new_status)
        if len(note_text) > 0:
            SupportCase.add_staff_note(case_id, current_user.full_name, current_user.role, note_text)
        flash("Case updated.", "success")
        return redirect(url_for("cases.view_case", case_id=case_id))
    return render_template("case_detail.html", case=case, statuses=VALID_STATUSES)

@cases_bp.route("/cases/<case_id>/assign", methods=["POST"])
@login_required
@role_required("admin")
def assign_case(case_id):
    staff_id = sanitize_string(request.form.get("staff_id", ""), 40)
    staff_doc = mongo.db.users.find_one({"_id": ObjectId(staff_id), "role": {"$in": ["staff", "admin"]}})
    if staff_doc:
        SupportCase.assign_staff(case_id, staff_id, staff_doc["full_name"])
        flash("Case assigned.", "success")
    return redirect(url_for("cases.dashboard"))

@cases_bp.route("/admin/users", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin_users():
    if request.method == "POST":
        target_id = sanitize_string(request.form.get("user_id", ""), 40)
        new_role = sanitize_string(request.form.get("role", ""), 20)
        if new_role in ("student", "staff", "admin"):
            mongo.db.users.update_one({"_id": ObjectId(target_id)}, {"$set": {"role": new_role}})
            flash("Role updated.", "success")
        return redirect(url_for("cases.admin_users"))
    return render_template("admin_users.html", users=list(mongo.db.users.find()))

@cases_bp.route("/admin/audit-logs")
@login_required
@role_required("admin")
def audit_logs():
    return render_template("audit_logs.html", logs=list(mongo.db.audit_logs.find().sort("timestamp", -1).limit(100)))
