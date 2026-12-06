"""
User Domain Model and Authentication Persistence Layer.

Security and STRIDE Alignment:
- Spoofing (S): Passwords are never stored in plaintext; PBKDF2-SHA256 salted hashes
  via Werkzeug protect credentials at rest across the Application-to-Database Trust Boundary.
- Denial of Service / Brute Force (D): Tracks consecutive failed logins and enforces a
  15-minute account lockout after 5 failed attempts.
- Scenario Compliance: Captures Student ID and Course/Programme attributes alongside
  role-based access privileges (student, staff, admin).
"""
from datetime import datetime, timedelta, timezone
from bson import ObjectId
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from app.extensions import mongo, login_manager


class User(UserMixin):
    """Authenticated portal user entity supporting Student, Staff, and Admin roles."""

    def __init__(self, user_doc):
        # Convert MongoDB ObjectId to string for safe session serialisation
        self.id = str(user_doc['_id'])
        self.full_name = user_doc.get('full_name', '')
        self.email = user_doc.get('email', '')
        self.student_number = user_doc.get('student_number', 'N/A')
        self.course = user_doc.get('course', 'General Studies')
        self.password_hash = user_doc.get('password_hash', '')
        self.role = user_doc.get('role', 'student')
        self.failed_login_attempts = user_doc.get('failed_login_attempts', 0)
        self.locked_until = user_doc.get('locked_until')
        self.created_at = user_doc.get('created_at')

    @staticmethod
    def create_user(full_name, email, password, role='student', student_number='N/A', course='General Studies'):
        """Provision a new user document with a salted PBKDF2 password hash."""
        user_doc = {
            'full_name': full_name,
            'email': email.lower().strip(),
            'student_number': student_number or 'N/A',
            'course': course or 'General Studies',
            # Salted cryptographic hash prevents credential recovery if DB is compromised
            'password_hash': generate_password_hash(password),
            # Least-privilege default role ('student') unless explicitly provisioned
            'role': role,
            'failed_login_attempts': 0,
            'locked_until': None,
            'created_at': datetime.now(timezone.utc)
        }
        result = mongo.db.users.insert_one(user_doc)
        user_doc['_id'] = result.inserted_id
        return User(user_doc)

    @staticmethod
    def find_by_email(email):
        """Lookup user by normalised email; type-checked to block NoSQL operator injection."""
        if not isinstance(email, str):
            return None
        doc = mongo.db.users.find_one({'email': email.lower().strip()})
        return User(doc) if doc else None

    def verify_password(self, password):
        """Constant-time hash comparison to prevent timing side-channel attacks."""
        return check_password_hash(self.password_hash, password)

    def update_password(self, new_password):
        """Rotate user password with a fresh cryptographic salt."""
        mongo.db.users.update_one(
            {'_id': ObjectId(self.id)},
            {'$set': {'password_hash': generate_password_hash(new_password)}}
        )

    def update_profile(self, full_name, student_number, course):
        """Update non-privileged profile metadata."""
        mongo.db.users.update_one(
            {'_id': ObjectId(self.id)},
            {'$set': {
                'full_name': full_name,
                'student_number': student_number,
                'course': course
            }}
        )

    def is_locked(self):
        """Check whether brute-force lockout window is currently active."""
        if self.locked_until:
            lock_time = self.locked_until.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) < lock_time:
                return True
        return False

    def record_failed_login(self):
        """Increment failed login counter and trigger 15-minute lockout on 5th failure."""
        attempts = self.failed_login_attempts + 1
        update = {'failed_login_attempts': attempts}
        if attempts >= 5:
            update['locked_until'] = datetime.now(timezone.utc) + timedelta(minutes=15)
        mongo.db.users.update_one({'_id': ObjectId(self.id)}, {'$set': update})

    def reset_login_attempts(self):
        """Clear brute-force counters upon successful authentication."""
        mongo.db.users.update_one(
            {'_id': ObjectId(self.id)},
            {'$set': {'failed_login_attempts': 0, 'locked_until': None}}
        )


@login_manager.user_loader
def load_user(user_id):
    """Reload authenticated user from MongoDB session identifier."""
    try:
        doc = mongo.db.users.find_one({'_id': ObjectId(user_id)})
        return User(doc) if doc else None
    except Exception:
        return None
