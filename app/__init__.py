from flask import Flask, render_template
from app.config import Config
from app.extensions import mongo, login_manager, csrf, limiter, talisman

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    mongo.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    csp = {"default-src": "'self'", "style-src": ["'self'", "'unsafe-inline'"], "script-src": ["'self'"]}
    talisman.init_app(app, force_https=False, content_security_policy=csp)
    from app.models import user
    from app.routes.auth import auth_bp
    from app.routes.cases import cases_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(cases_bp)
    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("base.html", page_title="403 Forbidden"), 403
    @app.errorhandler(404)
    def not_found(_e):
        return render_template("base.html", page_title="404 Not Found"), 404
    return app
