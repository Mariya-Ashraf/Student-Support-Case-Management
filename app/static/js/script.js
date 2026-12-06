document.addEventListener("DOMContentLoaded", function () {
  const regForm = document.querySelector('form[action*="register"]');
  if (!regForm) return;
  const pwd = regForm.querySelector('input[name="password"]');
  const confirmPwd = regForm.querySelector('input[name="confirm_password"]');
  if (!pwd || !confirmPwd) return;

  function validateMatch() {
    if (confirmPwd.value && pwd.value !== confirmPwd.value) {
      confirmPwd.setCustomValidity("Passwords do not match.");
    } else {
      confirmPwd.setCustomValidity("");
    }
  }
  pwd.addEventListener("input", validateMatch);
  confirmPwd.addEventListener("input", validateMatch);
});
