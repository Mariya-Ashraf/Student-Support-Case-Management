// Client-side validation for immediate user feedback (backed by strict server-side checks)
document.addEventListener('DOMContentLoaded', () => {
    const regForm = document.getElementById('registerForm');
    if (regForm) {
        regForm.addEventListener('submit', (event) => {
            const pwd = document.getElementById('password').value;
            const confirm = document.getElementById('ponfirm_password').value;
            if (pwd !== confirm) {
                event.preventDefault();
                alert('Passwords do not match. Please re-enter.');
            }
        });
    }
});
