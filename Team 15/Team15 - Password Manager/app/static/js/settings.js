document.addEventListener("DOMContentLoaded", function () {
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
    const profileMessage = document.getElementById("profileMessage");
    const passwordMessage = document.getElementById("passwordSettingsMessage");
    const timeoutMessage = document.getElementById("timeoutMessage");

    async function api(url, options = {}) {
        const headers = {
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            ...options.headers
        };
        if (options.method && options.method !== "GET") headers["X-CSRFToken"] = csrfToken;
        const response = await fetch(url, { ...options, headers });
        const result = await response.json();
        if (!response.ok || !result.ok) throw new Error(result.error || "Request failed.");
        return result;
    }

    function bindForm(formId, messageElement, successFallback) {
        const form = document.getElementById(formId);
        if (!form) return;
        form.addEventListener("submit", async event => {
            event.preventDefault();
            messageElement.textContent = "";
            try {
                const result = await api(form.action, {
                    method: "POST",
                    body: new FormData(form)
                });
                messageElement.textContent = result.message || successFallback;
                if (formId === "profileForm" && result.username) {
                    document.querySelector(".user-profile span").textContent = `Welcome, ${result.username}!`;
                    document.getElementById("userName").value = result.username;
                }
                if (formId === "changePasswordForm") form.reset();
                if (formId === "timeoutForm") {
                    document.getElementById("timeoutMinutes").value = result.vault_timeout_minutes;
                }
            } catch (error) {
                messageElement.textContent = error.message || "Unable to contact the server.";
            }
        });
    }

    bindForm("profileForm", profileMessage, "Username updated.");
    bindForm("changePasswordForm", passwordMessage, "Master password updated.");
    bindForm("timeoutForm", timeoutMessage, "Vault timeout updated.");

    api("/api/settings").then(settings => {
        document.getElementById("userName").value = settings.username;
        document.getElementById("timeoutMinutes").value = settings.vault_timeout_minutes;
        document.getElementById("twoFactorMessage").textContent =
            settings.totp_enabled
                ? "Two-factor authentication is enabled."
                : "Two-factor authentication is not enabled.";
    }).catch(error => {
        document.getElementById("twoFactorMessage").textContent =
            error.message || "Unable to load settings.";
    });
});
