# UniCare Shield ? Secure Student Support Case Management System (COM7033)

## 1. Business Context & Scenario Alignment
University Student Support Services handle highly sensitive disclosures across **Academic Support, Financial Concerns, Wellbeing Support, Disability Support, Accommodation Issues, and General Support**. **UniCare Shield** replaces ad-hoc emails and spreadsheets with a zero-trust Python/Flask and MongoDB Atlas web application enforcing role-based access control (RBAC), field-level encryption at rest, anti-CSRF protection, brute-force rate limiting, and recorded UTC security audit trails.

---

## 2. System Architecture & Trust-Boundary Diagram

```text
+-----------------------------------------------------------------------------------+
|                        TRUST BOUNDARY 1: UNTRUSTED CLIENT                         |
|   Student Browser  |  Support Advisor (Staff) Browser  |  Administrator Browser   |
+-----------------------------------------+-----------------------------------------+
                                          | HTTPS / TLS + Flask-Talisman Headers
                                          | + Flask-WTF Anti-CSRF Tokens
                                          v
+-----------------------------------------------------------------------------------+
|                  TRUST BOUNDARY 2: FLASK APPLICATION LAYER                        |
|  * Auth & Session Control : PBKDF2-SHA256, Portal Role Check, session.clear()     |
|  * Rate Limiting & Lockout: Flask-Limiter (10/min) + 5-Attempt Account Lockout    |
|  * Input Sanitisation     : sanitize_string() length/type checks + Allowlists     |
|  * Access Control (RBAC)  : @role_required + IDOR Ownership Check (HTTP 403)      |
|  * Cryptographic Engine   : Fernet (AES-128-CBC + HMAC-SHA256) In-Memory Layer    |
+-----------------------------------------+-----------------------------------------+
                                          | TLS Connection (PyMongo / pymongo.errors)
                                          v
+-----------------------------------------------------------------------------------+
|                  TRUST BOUNDARY 3: PERSISTENCE LAYER (MONGODB ATLAS)              |
|  * users      : PBKDF2 password_hash, role, failed_attempts, locked_until         |
|  * cases      : Metadata + encrypted_description (Fernet ciphertext) + notes      |
|  * audit_logs : Recorded UTC timestamp, event_type, actor_email, ip_address       |
+-----------------------------------------------------------------------------------+
```

---

## 3. Requirements Traceability (Scenario -> Threat -> Control)

| Business Requirement | STRIDE Threat | Trust Boundary | Implemented Security Control | Verification |
| :--- | :--- | :--- | :--- | :--- |
| Verified student & staff authentication | **Spoofing (S)** | Client -> Flask Auth | Salted PBKDF2-SHA256 hashing (`werkzeug.security`), complex password policy, portal-tab role check, `session.clear()` | Unit & auth integration tests |
| Protect case integrity & prevent injection | **Tampering (T)** | User Input -> MongoDB | Type/length input sanitisation (`sanitize_string`), category/status allowlists, Flask-WTF anti-CSRF tokens | Input & CSRF rejection tests |
| Accountability for sensitive case actions | **Repudiation (R)** | App Logic -> `audit_logs` | Recorded UTC security audit events capturing logins, role changes, case updates, and blocked IDOR probes | Admin Security Audit Logs view |
| Confidentiality of wellbeing disclosures | **Information Disclosure (I)** | App Memory -> MongoDB Atlas | Field-level symmetric encryption via **Fernet (AES-128-CBC + HMAC-SHA256)** prior to DB persistence | Ciphertext verification test |
| Mitigate automated credential stuffing | **Denial of Service (D)** | External Client -> Auth Routes | IP rate limiting via `Flask-Limiter` (`10/min`) + 15-minute account lockout after 5 failed logins | Brute-force lockout test |
| Prevent cross-student data exposure | **Elevation of Privilege (E)** | Session -> Case Object | `@role_required` RBAC decorators + object ownership checks (`student_id == current_user.id`) returning `HTTP 403` | End-to-end IDOR `HTTP 403` test |

---

## 4. Setup, Environment Configuration & Testing Instructions

### Step 1: Clone & Create Virtual Environment
```bash
git clone https://github.com/Mariya-Ashraf/Student-Support-Case-Management.git
cd Student-Support-Case-Management
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### Step 2: Generate a Fernet Encryption Key & Secret Key
Run these commands in your activated virtual environment to generate your cryptographic keys:
```bash
python -c "from cryptography.fernet import Fernet; print('ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))"
```

### Step 3: Configure `.env` & MongoDB Atlas
1. Create a free cluster in **MongoDB Atlas**, create a database user, whitelist your IP address, and copy your Python driver connection string (`mongodb+srv://...`).
2. Create a `.env` file in the project root (excluded from Git via `.gitignore`) with:
```env
SECRET_KEY=paste_your_generated_hex_secret_key_here
ENCRYPTION_KEY=paste_your_generated_fernet_key_here
MONGO_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
MONGO_DB_NAME=unicare_shield
```

### Step 4: Launch the Application
```bash
python run.py
```
Open **`http://127.0.0.1:5000`** in your browser. *(Note: For demonstration setup, the very first registered user is assigned the `admin` role; all subsequent registrations default to `student` under the Principle of Least Privilege.)*

### Step 5: Run the Automated Security Test Suite
Execute the full `pytest` suite (using `mongomock` for isolated in-memory database testing):
```bash
python -m pytest -v
```

---

## 5. Critical Evaluation: Residual Risks, Limitations & Trade-Offs
* **Audit Log Storage Integrity:** The application records structured UTC security audit events in the `audit_logs` collection, but standard database privileges do not enforce cryptographic immutability. In a production deployment, logs should be streamed to write-once/append-only SIEM storage (e.g., AWS CloudWatch Object Lock or Splunk) to prevent privileged tampering.
* **First-User Administrator Bootstrap:** To allow straightforward local evaluation without manual database seeding, the first account registered on an empty database is granted `admin` privileges. In a production university system, public self-registration would be strictly restricted to `student` accounts, with `staff` and `admin` roles provisioned exclusively via institutional Single Sign-On (SSO / Entra ID).
* **Symmetric Key Management:** `ENCRYPTION_KEY` is loaded from `.env` outside source control. Production deployment should migrate key storage to a dedicated Hardware Security Module (HSM) or cloud Key Management Service (AWS KMS / Azure Key Vault) with automated key rotation.
* **Usability vs. Security Trade-Off:** Enforcing 8+ character mixed-case/symbol passwords, 30-minute session timeouts, and 5-attempt account lockouts adds minor user friction but substantially protects sensitive student wellbeing disclosures against unauthorised access.

---

## 6. Generative AI Disclosure Statement (Leeds Trinity University Policy)
I used generative AI (Google Gemini, 2026) to: brainstorm initial ideas about STRIDE threat modelling structure, suggest ways to break the assessment into smaller tasks, clarify IDOR security testing concepts, debug Flask-Talisman Content Security Policy and CSRF configurations, and refine CSS layout responsiveness. All code was reviewed, tested, and verified independently on my local environment.

**APA Reference:**  
Google. (2026). *Gemini* (Dec 2026 version) [Large language model]. https://gemini.google.com/
