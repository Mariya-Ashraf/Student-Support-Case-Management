import pytest
import mongomock
from cryptography.fernet import Fernet
from app import create_app
from app.extensions import mongo


@pytest.fixture
def app():
    """Create an isolated Flask test application backed by an in-memory mock MongoDB."""
    test_key = Fernet.generate_key().decode()
    app = create_app({
        'TESTING': True,
        'WTF_CSRF_ENABLED': False,
        'SECRET_KEY': 'test-secret-key-12345',
        'ENCRYPTION_KEY': test_key,
        'MONGO_URI': 'mongodb://localhost:27017/test_db2'
    })
    mongo.cx = mongomock.MongoClient()
    mongo.db = mongo.cx['test_db2']
    with app.app_context():
        yield app


@pytest.fixture
def client(app):
    """Provide a Flask test client for integration and end-to-end workflows."""
    return app.test_client()
