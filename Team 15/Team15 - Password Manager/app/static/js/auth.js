document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll(".toggle-password").forEach(button => {
        button.addEventListener("click", () => {
            const input = document.getElementById(button.dataset.target);
            if (!input) return;
            const show = input.type === "password";
            input.type = show ? "text" : "password";
            button.textContent = show ? "Hide" : "Show";
        });
    });

    const passwordInput = document.getElementById("password");
    const strengthFill = document.getElementById("strengthFill");
    const strengthText = document.getElementById("strengthText");
    if (passwordInput && strengthFill && strengthText) {
        passwordInput.addEventListener("input", () => {
            const password = passwordInput.value;
            let score = 0;
            if (password.length >= 12) score++;
            if (/[A-Z]/.test(password)) score++;
            if (/[a-z]/.test(password)) score++;
            if (/[0-9]/.test(password)) score++;
            if (/[^A-Za-z0-9]/.test(password)) score++;

            const levels = [
                { width: "0%", text: "Password strength" },
                { width: "20%", text: "Very Weak" },
                { width: "40%", text: "Weak" },
                { width: "60%", text: "Fair" },
                { width: "80%", text: "Strong" },
                { width: "100%", text: "Very Strong" }
            ];
            strengthFill.style.width = levels[score].width;
            strengthText.textContent = levels[score].text;
        });
    }

    async function submitAuthForm(form, messageElement, successText) {
        const formData = new FormData(form);
        const password = formData.get("password");
        if (form.id === "registerForm") {
            if (password !== formData.get("confirm_password")) {
                messageElement.textContent = "Passwords do not match.";
                messageElement.style.color = "#ff6b6b";
                return;
            }
            if (typeof password !== "string" || password.length < 12) {
                messageElement.textContent = "Master password must contain at least 12 characters.";
                messageElement.style.color = "#ff6b6b";
                return;
            }
        }

        const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
        try {
            const response = await fetch(form.action, {
                method: "POST",
                headers: {
                    "Accept": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                    "X-CSRFToken": csrfToken
                },
                body: formData
            });
            const result = await response.json();
            if (!response.ok || !result.ok) {
                throw new Error(result.error || "Unable to complete sign-in.");
            }
            messageElement.textContent = result.message || successText;
            messageElement.style.color = "#65e5cb";
            window.location.assign(result.next_url || (form.id === "registerForm" ? "/totp/setup" : "/dashboard.html"));
        } catch (error) {
            messageElement.textContent = error.message || "Unable to contact the server.";
            messageElement.style.color = "#ff6b6b";
        }
    }

    const registerForm = document.getElementById("registerForm");
    if (registerForm) {
        const message = document.getElementById("registerMessage");
        registerForm.addEventListener("submit", event => {
            event.preventDefault();
            submitAuthForm(registerForm, message, "Account created.");
        });
    }

    const loginForm = document.getElementById("loginForm");
    if (loginForm) {
        const message = document.getElementById("loginMessage");
        loginForm.addEventListener("submit", event => {
            event.preventDefault();
            submitAuthForm(loginForm, message, "Password verified.");
        });
    }
});
