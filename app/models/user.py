from datetime import datetime, timedelta, timezone
from bson import ObjectId
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from app.extensions import mongo, login_manager


class User(UserMixin):
    """User model representing Students, Support Staff, and Administrators."""

    def __init__(self, user_doc):
        self.id = str(user_doc['_id'])
        self.full_name = user_doc.get('full_name', '')
        self.email = user_doc.get('email', '')
        self.password_hash = user_doc.get('password_hash', '')
        self.role = user_doc.get('role', 'student')
        self.failed_login_attempts = user_doc.get('failed_login_attempts', 0)
        self.locked_until = user_doc.get('locked_until')

    @staticmethod
    def create_user(full_name, email, password, role='student'):
        user_doc = {
            'full_name': full_name,
            'email': email.lower(),
            'password_hash': generate_password_hash(password),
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
        if not isinstance(email, str):
            return None
        doc = mongo.db.users.find_one({'email': email.lower().strip()})
        return User(doc)  if doc else None

    def verify_password(self, password):
        return check_password_hash(self.password_hash, password)

    def is_locked(self):
        if self.locked_until:
            lock_time = self.locked_until.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) < lock_time:
                return True
        return False

    def record_failed_login(self):
        attempts = self.failed_login_attempts + 1
        update = {'failed_login_attempts': attempts}
        if attempts >= 5:
            update['locked_until'] = datetime.now(timezone.utc) + timedelta(minutes=15)
        mongo.db.users.update_one({'_id': ObjectId(self.id)}, {'$set': update})

    def reset_login_attempts(self):
        mongo.db.users.update_one({'_id': ObjectId(self.id)}, {'$set': {'failed_login_attempts': 0, 'locked_until': None}})


@login_manager.user_loader
def load_user(user_id):
    try:
        doc = mongo.db.users.find_one({'_id': ObjectId(user_id)})
        return User(doc)  if doc else None
    except Exception:
        return None
