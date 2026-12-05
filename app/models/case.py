from datetime import datetime, timezone
from bson import ObjectId
from app.extensions import mongo
from app.security import encrypt_text, decrypt_text, sanitize_string

SUPPORT_CATEGORIES = [
    'Academic Support',
    'Financial Concerns',
    'Wellbeing Support',
    'Disability Support',
    'Accommodation Issues',
    'Other Support Request'
]

VALID_STATUSES = ['Open', 'In Progress', 'Awaiting Student', 'Resolved', 'Closed']


class SupportCase:
    """Support case model with Fernet field-level encryption for sensitive details."""

    @staticmethod
    def create_case(student_id, student_name, student_email, category, subject, description):
        now = datetime.now(timezone.utc)
        case_doc = {
            'student_id': str(student_id),
            'student_name': sanitize_string(student_name, 80),
            'student_email': sanitize_string(student_email, 120),
            'category': category,
            'subject': sanitize_string(subject, 150),
            # Encrypt sensitive student disclosure before database storage (Confidentiality)
            'encrypted_description': encrypt_text(sanitize_string(description, 3000)),
            'status': 'Open',
            'assigned_staff_id': None,
            'assigned_staff_name': 'Unassigned',
            'internal_notes': [],
            'created_at': now,
            'updated_at': now
        }
        result = mongo.db.cases.insert_one(case_doc)
        return str(result.inserted_id)

    @staticmethod
    def format_case(doc):
        """Decrypt sensitive fields in memory for authorised roles only."""
        if not doc:
            return None
        doc['id'] = str(doc['_id'])
        doc['description'] = decrypt_text(doc.get('encrypted_description', ''))
        notes = []
        for n in doc.get('internal_notes', []):
            notes.append({
                'author_name': n.get('author_name', 'Staff'),
                'author_role': n.get('author_role', 'staff'),
                'created_at': n.get('created_at'),
                'content': decrypt_text(n.get('encrypted_content', ''))
            })
        doc['decrypted_notes'] = notes
        return doc

    @staticmethod
    def get_by_id(case_id):
        try:
            doc = mongo.db.cases.find_one({'_id': ObjectId(case_id)})
            return SupportCase.format_case(doc)
        except Exception:
            return None

    @staticmethod
    def get_for_user(user):
        """Enforce data isolation: students see only own cases, staff see assigned cases, admins see all."""
        if user.role == 'student':
            query = {'student_id': user.id}
        elif user.role == 'staff':
            query = {'assigned_staff_id': user.id}
        else:
            query = {}
        cursor = mongo.db.cases.find(query).sort('created_at', -1)
        return [SupportCase.format_case(d) for d in cursor]

    @staticmethod
    def add_staff_note(case_id, author_name, author_role, note_text):
        """Encrypt and append an internal staff/admin note to the case timeline."""
        note_doc = {
            'author_name': sanitize_string(author_name, 80),
            'author_role': author_role,
            'encrypted_content': encrypt_text(sanitize_string(note_text, 2000)),
            'created_at': datetime.now(timezone.utc)
        }
        mongo.db.cases.update_one(
            {'_id': ObjectId(case_id)},
            {'$push': {'internal_notes': note_doc}, '$set': {'updated_at': datetime.now(timezone.utc)}}
        )

    @staticmethod
    def update_status(case_id, new_status):
        mongo.db.cases.update_one(
            {'_id': ObjectId(case_id)},
            {'$set': {'status': new_status, 'updated_at': datetime.now(timezone.utc)}}
        )

    @staticmethod
    def assign_staff(case_id, staff_id, staff_name):
        mongo.db.cases.update_one(
            {'_id': ObjectId(case_id)},
            {'$set': {
                'assigned_staff_id': str(staff_id),
                'assigned_staff_name': sanitize_string(staff_name, 80),
                'status': 'In Progress',
                'updated_at': datetime.now(timezone.utc)
            }}
        )
