import re
from functools import wraps
from datetime import datetime, timezone
from flask import abort, current_app, request
from flask_login import current_user
from cryptography.fernet import Fernet, InvalidToken
from app.extensions import mongo


def get_cipher():
    """Return a Fernet symmetric encryption cipher using the configured key."""
    key = current_app.config.get('ENCRYPTION_KEY')
    return Fernet(key.encode())


def encrypt_text(plain_text):
    """Encrypt sensitive case details before storing them in MongoDB (Confidentiality)."""
    if not plain_text:
        return ''
    cipher = get_cipher()
    return cipher.encrypt(plain_text.encode('utf-8')).decode('utf-8')


def decrypt_text(cipher_text):
    """Decrypt sensitive case details only for authorised viewing."""
    if not cipher_text:
        return ''
    try:
        cipher = get_cipher()
        return cipher.decrypt(cipher_text.encode('utf-8')).decode('utf-8')
    except (InvalidToken, ValueError):
        return '[Unable to decrypt record]'


def sanitize_string(value, max_length=500):
    """Strip whitespace, enforce string type to prevent NoSQL operator injection, and limit length."""
    if not isinstance(value, str):
        return ''
    cleaned = value.strip()
    return cleaned[:max_length]


def is_strong_password(password):
    """Enforce strong password complexity: min 8 chars, upper, lower, digit, and special character."""
    if not isinstance(password, str) or len(password) < 8:
        return False
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'[0-9]', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?\:{}|<>_-]', password))
    return all([has_upper, has_lower, has_digit, has_special])


def role_required(*allowed_roles):
    """Decorator to enforce Role-Based Access Control (RBAC) across sensitive routes."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if current_user.role not in allowed_roles:
                log_security_event(
                    action='UNAUTHORIZED_ACCESS_ATTEMPT',
                    user_email=getattr(current_user, 'email', 'unknown'),
                    details=f'Attempted access to {request.path} requiring {allowed_roles}'
                )
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator


def log_security_event(action, user_email, details=''):
    """Record security-relevant events in MongoDB for non-repudiation and auditing."""
    mongo.db.audit_logs.insert_one({
        'timestamp': datetime.now(timezone.utc),
        'action': sanitize_string(action, 100),
        'user_email': sanitize_string(user_email, 120),
        'ip_address': request.remote_addr if request else 'system',
        'details': sanitize_string(details, 500)
    })
