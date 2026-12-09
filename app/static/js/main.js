// app/static/js/main.js

document.addEventListener("DOMContentLoaded", () => {
  setupPasswordToggles();
  setupPasswordStrengthMeter();
  setupConfirmModals();
});

// ========== Password Eye Toggle ==========
function setupPasswordToggles() {
  const buttons = document.querySelectorAll(".password-toggle");
  if (!buttons.length) return;

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      if (!targetId) return;

      const input = document.getElementById(targetId);
      if (!input) return;

      const icon = btn.querySelector("i");

      if (input.type === "password") {
        input.type = "text";
        if (icon) {
          icon.classList.remove("bi-eye");
          icon.classList.add("bi-eye-slash");
        }
      } else {
        input.type = "password";
        if (icon) {
          icon.classList.remove("bi-eye-slash");
          icon.classList.add("bi-eye");
        }
      }
    });
  });
}

// ========== Password Strength Meter (Register / Password Change) ==========
function setupPasswordStrengthMeter() {
  const pwdInput = document.getElementById("password");
  const bar = document.getElementById("password-strength-bar");
  const barWrapper = document.querySelector(".password-strength-bar");
  const text = document.getElementById("password-strength-text");

  if (!pwdInput || !bar || !barWrapper || !text) {
    return;
  }

  pwdInput.addEventListener("input", () => {
    const value = pwdInput.value || "";

    if (!value.length) {
      barWrapper.classList.add("d-none");
      bar.style.width = "0%";
      bar.className = "progress-bar";
      text.textContent = "";
      return;
    }

    const { score, label } = evaluatePasswordStrength(value);
    barWrapper.classList.remove("d-none");

    let percent = 25;
    let colorClass = "bg-danger";

    if (score === 2) {
      percent = 50;
      colorClass = "bg-warning";
    } else if (score === 3) {
      percent = 75;
      colorClass = "bg-info";
    } else if (score >= 4) {
      percent = 100;
      colorClass = "bg-success";
    }

    bar.className = "progress-bar";
    bar.classList.add(colorClass);
    bar.style.width = `${percent}%`;
    text.textContent = `Strength: ${label}`;
  });
}

function evaluatePasswordStrength(pwd) {
  let score = 0;

  if (pwd.length >= 10) score++;
  if (pwd.length >= 14) score++;
  if (/[a-z]/.test(pwd) && /[A-Z]/.test(pwd)) score++;
  if (/\d/.test(pwd)) score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;

  if (score >= 4) score = 4;

  let label = "Very Weak";
  if (score === 1) label = "Weak";
  else if (score === 2) label = "Medium";
  else if (score === 3) label = "Strong";
  else if (score === 4) label = "Very Strong";

  return { score, label };
}

// ========== Bootstrap Modal Confirmation ==========
function setupConfirmModals() {
  const modalEl = document.getElementById("confirmActionModal");
  const msgEl = document.getElementById("confirmActionMessage");
  const confirmBtn = document.getElementById("confirmActionBtn");

  if (!modalEl || !msgEl || !confirmBtn || typeof bootstrap === "undefined") {
    return;
  }

  const modal = new bootstrap.Modal(modalEl);
  let pendingForm = null;

  document.querySelectorAll("form.confirm-submit").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (form.dataset.confirmed === "true") {
        form.dataset.confirmed = "false";
        return;
      }
      event.preventDefault();
      pendingForm = form;
      msgEl.textContent =
        form.getAttribute("data-confirm-message") || "Are you sure you want to proceed?";
      modal.show();
    });
  });

  confirmBtn.addEventListener("click", () => {
    if (!pendingForm) return;
    const formToSubmit = pendingForm;
    pendingForm = null;
    formToSubmit.dataset.confirmed = "true";
    modal.hide();
    formToSubmit.submit();
  });
}
