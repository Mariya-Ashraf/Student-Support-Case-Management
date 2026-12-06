import os
from datetime import timedelta
from dotenv import load_dotenv

# Load sensitive configuration values from the local .env file
# so secrets are never hard-coded in source control.
load_dotenv()


class Config:
    # Secret key used by Flask and Flask-WTF to sign session cookies and CSRF tokens.
    SECRET_KEY = os.getenv('SECRET_KEY')

    # MongoDB Atlas connection URI loaded securely from environment variables.
    MONGO_URI = os.getenv('MONGO_URI')

    # Symmetric Fernet key used to encrypt sensitive student support case descriptions.
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY')

    # Session security controls to mitigate session hijacking and CSRF risks:
    # HttpOnly prevents client-side JavaScript from reading session cookies (XSS defence).
    SESSION_COOKIE_HTTPONLY = True
    # SameSite=Lax restricts cross-site cookie transmission against CSRF attacks.
    SESSION_COOKIE_SAMESITE = 'Lax'
    # Automatically expire inactive sessions after 30 minutes.
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Enable Flask-WTF CSRF protection globally across all POST forms.
    WTF_CSRF_ENABLED = True

    MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "unicare_shield")
