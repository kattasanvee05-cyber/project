document.addEventListener("DOMContentLoaded", function () {
    const form = document.getElementById("totpForm");
    const message = document.getElementById("totpMessage");
    const recoverySection = document.getElementById("recoveryCodes");
    const recoveryList = document.getElementById("recoveryCodeList");
    const continueButton = document.getElementById("continueAfterRecovery");
    if (!form) return;

    form.addEventListener("submit", async event => {
        event.preventDefault();
        message.textContent = "";
        try {
            const response = await fetch(form.action, {
                method: "POST",
                headers: {
                    "Accept": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                    "X-CSRFToken": document.querySelector('meta[name="csrf-token"]')?.content || ""
                },
                body: new FormData(form)
            });
            const result = await response.json();
            if (!response.ok || !result.ok) {
                throw new Error(result.error || "Verification failed.");
            }
            if (Array.isArray(result.recovery_codes)) {
                recoveryList.replaceChildren();
                result.recovery_codes.forEach(code => {
                    const item = document.createElement("div");
                    item.className = "code-box";
                    item.textContent = code;
                    recoveryList.appendChild(item);
                });
                form.hidden = true;
                recoverySection.hidden = false;
                message.textContent = result.message;
                return;
            }
            message.textContent = result.message || "Verified.";
            window.location.assign(result.next_url || "/dashboard.html");
        } catch (error) {
            message.textContent = error.message || "Unable to contact the server.";
        }
    });

    if (continueButton) {
        continueButton.addEventListener("click", () => {
            window.location.assign("/dashboard.html");
        });
    }
});
