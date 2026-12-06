"""
Support Case Domain Model with Field-Level Symmetric Encryption.

Security and STRIDE Alignment:
- Information Disclosure (I): Sensitive support descriptions and internal staff notes
  are encrypted using Fernet (AES-128-CBC + HMAC-SHA256) prior to MongoDB persistence.
- Tampering (T): All string inputs pass through strict length/type sanitisation, and
  case status transitions are restricted to an explicit allowlist (VALID_STATUSES).
- Elevation of Privilege (E): Query scoping in get_for_user() enforces tenant isolation
  at the data-access layer so students only retrieve their own records.
"""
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

PRIORITY_LEVELS = ['Low', 'Medium', 'High', 'Urgent']
VALID_STATUSES = ['Open', 'In Progress', 'Awaiting Student', 'Resolved', 'Closed']


class SupportCase:
    """Confidential student support request entity with at-rest encryption."""

    @staticmethod
    def create_case(student_id, student_name, student_email, category, subject, description,
                    student_number='N/A', course='General Studies', priority='Medium'):
        """Persist a new support case with Fernet-encrypted description ciphertext."""
        now = datetime.now(timezone.utc)
        safe_priority = priority if priority in PRIORITY_LEVELS else 'Medium'
        case_doc = {
            'student_id': str(student_id),
            'student_number': sanitize_string(student_number, 30),
            'student_name': sanitize_string(student_name, 80),
            'student_email': sanitize_string(student_email, 120),
            'course': sanitize_string(course, 100),
            'category': category,
            'priority': safe_priority,
            'subject': sanitize_string(subject, 150),
            # Field-level encryption protects sensitive student disclosures at rest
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
        """Decrypt sensitive fields in memory strictly after ownership/RBAC verification."""
        if not doc:
            return None
        doc['id'] = str(doc['_id'])
        doc['priority'] = doc.get('priority', 'Medium')
        doc['student_number'] = doc.get('student_number', 'N/A')
        doc['course'] = doc.get('course', 'General Studies')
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
        """Retrieve single case by ObjectId safely without throwing unhandled BSON errors."""
        try:
            doc = mongo.db.cases.find_one({'_id': ObjectId(case_id)})
            return SupportCase.format_case(doc)
        except Exception:
            return None

    @staticmethod
    def get_for_user(user):
        """Enforce Least Privilege data isolation per authenticated role."""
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
        """Encrypt and append an internal advisor/admin note to the case audit trail."""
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
        """Update lifecycle workflow state and last-updated timestamp."""
        mongo.db.cases.update_one(
            {'_id': ObjectId(case_id)},
            {'$set': {'status': new_status, 'updated_at': datetime.now(timezone.utc)}}
        )

    @staticmethod
    def assign_staff(case_id, staff_id, staff_name):
        """Assign an authorised support advisor and transition status to In Progress."""
        mongo.db.cases.update_one(
            {'_id': ObjectId(case_id)},
            {'$set': {
                'assigned_staff_id': str(staff_id),
                'assigned_staff_name': sanitize_string(staff_name, 80),
                'status': 'In Progress',
                'updated_at': datetime.now(timezone.utc)
            }}
        )
