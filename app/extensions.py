from flask_pymongo import PyMongo
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

# Initialise Flask extensions centrally to keep the application modular.
mongo = PyMongo()

# Flask-Login manages authenticated user sessions and access control.
login_manager = LoginManager()
login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'warning'

# CSRFProtect validates anti-CSRF tokens on every state-changing form submission.
csrf = CSRFProtect()

# Flask-Limiter protects login and registration routes from brute-force attacks.
limiter = Limiter(key_func=get_remote_address, default_limits=['200 per day', '60 per hour'])

# Flask-Talisman enforces security HTTP headers (XSS protection, frame options, CSP).
talisman = Talisman()
