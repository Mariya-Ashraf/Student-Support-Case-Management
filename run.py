from app import create_app

# Entry point for running the Student Support Case Management System.
app = create_app()

if __name__ == '__main__':
    # Debug mode is disabled by default in production to avoid leaking stack traces.
    app.run(host='127.0.0.1', port=5000, debug=False)
