# UniCare Shield — Secure Student Support Case Management System (COM7033)

## 1. Business Context & Scenario Alignment
University Student Support Services handle highly sensitive student disclosures across **Academic Support, Financial Concerns, Wellbeing Support, Disability Support, and Accommodation Issues**. Replacing ad-hoc emails and spreadsheets with a centralised, zero-trust Flask + MongoDB Atlas application ensures confidentiality, role-based segregation of duties, and tamper-evident auditing.

## 2. Requirements Traceability (Scenario -> Business Need -> STRIDE Threat -> Mitigation)
| Business Need | STRIDE Threat | Trust Boundary | Implemented Security Control |
| :--- | :--- | :--- | :--- |
| Verified student/staff login | **Spoofing (S)** | Browser -> Flask Auth | Salted PBKDF2-SHA256 hashing (`werkzeug.security`), strong password regex, portal-tab role verification, `session.clear()` on login |
| Protect case integrity | **Tampering (T)** | User Input -> MongoDB | Strict type/length input sanitisation (`sanitize_string`), status/category allowlists, Flask-WTF CSRF tokens |
| Non-repudiation of actions | **Repudiation (R)** | App Logic -> `audit_logs` | Immutable UTC security audit trail logging logins, role changes, case actions, and blocked IDOR probes |
| Protect wellbeing disclosures | **Information Disclosure (I)** | App Memory -> MongoDB Atlas | Field-level symmetric encryption via **Fernet (AES-128-CBC + HMAC-SHA256)**; in-memory decryption strictly post-RBAC |
| Prevent login brute-force | **Denial of Service (D)** | External Client -> Auth Routes | IP rate limiting via `Flask-Limiter` (`10/min`) + 15-minute account lockout after 5 failed attempts |
| Prevent cross-student spying | **Elevation of Privilege (E)** | Authenticated Session -> Case Record | `@role_required` RBAC decorators + object-level ownership checks (`student_id == current_user.id`) returning `HTTP 403` |

## 3. Critical Evaluation: Residual Risks & Trade-Offs
* **Usability vs. Security:** Enforcing 8+ character complex passwords, 30-minute session timeouts, and 15-minute lockouts increases login friction slightly but substantially reduces credential-stuffing exposure on sensitive wellbeing records.
* **Key Management Residual Risk:** Symmetric Fernet keys are stored in `.env` outside version control; in production deployment, migrating to a cloud Key Management Service (AWS KMS / Azure Key Vault) would eliminate local `.env` exposure.
* **Rate-Limiter Storage:** `Flask-Limiter` currently uses in-memory storage suitable for single-process evaluation; multi-worker production deployments should configure Redis storage.

## 4. Setup, Execution & Automated Testing
Run the automated unit, integration, and end-to-end security test suite:
## 5. Generative AI Disclosure Statement (Leeds Trinity University Policy)
I used generative AI (Google Gemini, 2026) to: brainstorm initial ideas about STRIDE threat modelling structure, suggest ways to break the assessment into smaller tasks, clarify IDOR security testing concepts, debug Flask-Talisman Content Security Policy and CSRF configurations, and refine CSS layout responsiveness. All code was reviewed, tested, and verified independently on my local environment.
