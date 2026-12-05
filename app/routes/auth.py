from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions import mongo, limiter
from app.models.user import User
from app.security import is_strong_password, sanitize_string, log_security_event

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    if request.method == "POST":
        full_name = sanitize_string(request.form.get("full_name", ""), 80)
        email = sanitize_string(request.form.get("email", ""), 120).lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(full_name) < 2 or "@" not in email:
            flash("Please enter a valid full name and university email.", "danger")
            return render_template("register.html")
        if password != confirm or not is_strong_password(password):
            flash("Passwords must match and meet complexity requirements.", "danger")
            return render_template("register.html")
        if User.find_by_email(email):
            flash("Registration could not be completed. Please try logging in.", "warning")
            return redirect(url_for("auth.login"))
        role = "admin" if mongo.db.users.count_documents({}) == 0 else "student"
        User.create_user(full_name, email, password, role=role)
        log_security_event("USER_REGISTERED", email, f"Registered with role={role}")
        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    if request.method == "POST":
        email = sanitize_string(request.form.get("email", ""), 120).lower()
        password = request.form.get("password", "")
        user = User.find_by_email(email)
        if user and user.is_locked():
            log_security_event("LOGIN_LOCKED_BLOCK", email, "Login attempted while locked")
            flash("Account temporarily locked due to failed attempts. Try again in 15 minutes.", "danger")
            return render_template("login.html")
        if user and user.verify_password(password):
            user.reset_login_attempts()
            session.clear()
            login_user(user)
            log_security_event("LOGIN_SUCCESS", email, "Authenticated successfully")
            return redirect(url_for("cases.dashboard"))
        if user:
            user.record_failed_login()
        log_security_event("LOGIN_FAILED", email, "Invalid credentials supplied")
        flash("Invalid email or password.", "danger")
    return render_template("login.html")

@auth_bp.route("/logout")
@login_required
def logout():
    log_security_event("LOGOUT", current_user.email, "User logged out")
    logout_user()
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))
