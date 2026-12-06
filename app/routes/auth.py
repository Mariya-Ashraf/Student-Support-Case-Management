"""
Authentication, Registration, Profile and Session Lifecycle Routes.

Security and STRIDE Alignment:
- Spoofing (S): Enforces strong password policy, generic login error messages (preventing
  account enumeration), and session regeneration (session.clear()) upon login to prevent
  session fixation attacks.
- Denial of Service (D): Applies Flask-Limiter IP rate limiting (10/min) alongside
  account-level lockout.
- Repudiation (R): Writes immutable audit trail events for every registration, login,
  failed login, lockout, password change, and logout.
"""
from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions import mongo, limiter
from app.models.user import User
from app.security import is_strong_password, sanitize_string, log_security_event

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def home():
    """Public landing page showcasing portal capabilities and security architecture."""
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    return render_template("home.html", page_title="UniCare Shield | Secure Student Support Portal")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def register():
    """Register a new portal user; first user becomes Admin, subsequent users default to Student."""
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    if request.method == "POST":
        full_name = sanitize_string(request.form.get("full_name", ""), 80)
        student_number = sanitize_string(request.form.get("student_number", "STU-2026"), 30)
        course = sanitize_string(request.form.get("course", "MSc Data Science & AI"), 100)
        email = sanitize_string(request.form.get("email", ""), 120).lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        # Server-side input validation (never trust client-side HTML5 attributes alone)
        if len(full_name) < 2 or "@" not in email:
            flash("Please enter a valid full name and university email.", "danger")
            return render_template("register.html")
        if password != confirm or not is_strong_password(password):
            flash("Passwords must match and meet complexity requirements (8+ chars, upper, lower, digit, symbol).", "danger")
            return render_template("register.html")
        # Generic response prevents email enumeration attacks (OWASP Authentication Cheat Sheet)
        if User.find_by_email(email):
            flash("Registration could not be completed. Please try logging in.", "warning")
            return redirect(url_for("auth.login"))

        # Bootstrap first user as Administrator; enforce Least Privilege ('student') thereafter
        role = "admin" if mongo.db.users.count_documents({}) == 0 else "student"
        User.create_user(full_name, email, password, role=role, student_number=student_number, course=course)
        log_security_event("USER_REGISTERED", email, f"Registered with role={role}")
        flash("Registration successful! Please sign in with your credentials.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """Authenticate user credentials with brute-force lockout and session fixation protection."""
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    selected_role = sanitize_string(request.args.get("role", "student"), 20)
    if request.method == "POST":
        email = sanitize_string(request.form.get("email", ""), 120).lower()
        password = request.form.get("password", "")
        user = User.find_by_email(email)

        if user and user.is_locked():
            log_security_event("LOGIN_LOCKED_BLOCK", email, "Login attempted while account locked")
            flash("Account temporarily locked due to failed attempts. Try again in 15 minutes.", "danger")
            return render_template("login.html", selected_role=selected_role)

        if user and user.verify_password(password):
            portal_role = sanitize_string(request.form.get("portal_role", ""), 20)
            if portal_role in ("student", "staff", "admin") and user.role != portal_role:
                log_security_event("ROLE_PORTAL_MISMATCH", email, f"Account role '{user.role}' attempted login via '{portal_role}' portal tab")
                flash(f"Access denied: this account is not registered for the {portal_role.title()} portal.", "danger")
                return render_template("login.html", selected_role=portal_role)
            user.reset_login_attempts()
            # Clear pre-authentication session state to mitigate Session Fixation (CWE-384)
            session.clear()
            session.permanent = True
            login_user(user)
            log_security_event("LOGIN_SUCCESS", email, f"Authenticated successfully as {user.role}")
            return redirect(url_for("cases.dashboard"))

        if user:
            user.record_failed_login()
        log_security_event("LOGIN_FAILED", email, "Invalid credentials supplied")
        flash("Invalid email or password.", "danger")
    return render_template("login.html", selected_role=selected_role)


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """Allow authenticated users to view/update their profile and rotate their password."""
    if request.method == "POST":
        action = request.form.get("form_action", "profile")
        if action == "password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not current_user.verify_password(current_pw):
                flash("Current password is incorrect.", "danger")
            elif new_pw != confirm_pw or not is_strong_password(new_pw):
                flash("New password must match and satisfy complexity rules.", "danger")
            else:
                current_user.update_password(new_pw)
                log_security_event("PASSWORD_CHANGED", current_user.email, "User rotated account password")
                flash("Password updated securely.", "success")
        else:
            full_name = sanitize_string(request.form.get("full_name", ""), 80)
            student_number = sanitize_string(request.form.get("student_number", ""), 30)
            course = sanitize_string(request.form.get("course", ""), 100)
            if len(full_name) >= 2:
                current_user.update_profile(full_name, student_number, course)
                log_security_event("PROFILE_UPDATED", current_user.email, "Updated personal profile attributes")
                flash("Profile details saved.", "success")
        return redirect(url_for("auth.profile"))
    return render_template("profile.html")


@auth_bp.route("/logout")
@login_required
def logout():
    """Terminate authenticated session and purge server-side session cookies."""
    log_security_event("LOGOUT", current_user.email, "User logged out securely")
    logout_user()
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))
