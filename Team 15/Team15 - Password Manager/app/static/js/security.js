document.addEventListener("DOMContentLoaded", function () {
    const scanButton = document.getElementById("scanSecurity");
    const resultsElement = document.getElementById("securityResults");
    const scoreElement = document.getElementById("securityScore");
    const weakElement = document.getElementById("weakCount");
    const reusedElement = document.getElementById("reusedCount");

    scanButton.addEventListener("click", async () => {
        scanButton.disabled = true;
        try {
            const response = await fetch("/api/security-report", {
                headers: { "Accept": "application/json" }
            });
            const result = await response.json();
            if (!response.ok || !result.ok) throw new Error(result.error || "Security scan failed.");

            scoreElement.textContent = result.score === null ? "--" : `${result.score}%`;
            weakElement.textContent = result.weak_count;
            reusedElement.textContent = result.reused_count;
            resultsElement.replaceChildren();

            if (result.total === 0) {
                resultsElement.textContent = "No credentials found. Add passwords to your vault before scanning.";
                return;
            }
            if (!result.weak.length && !result.reused.length) {
                resultsElement.textContent = "No basic password issues detected.";
                return;
            }
            if (result.weak.length) {
                const heading = document.createElement("h3");
                heading.textContent = "Weak Passwords";
                resultsElement.appendChild(heading);
                result.weak.forEach(name => {
                    const item = document.createElement("p");
                    item.textContent = `${name} — Password needs improvement`;
                    resultsElement.appendChild(item);
                });
            }
            if (result.reused.length) {
                const heading = document.createElement("h3");
                heading.textContent = "Reused Passwords";
                resultsElement.appendChild(heading);
                result.reused.forEach(name => {
                    const item = document.createElement("p");
                    item.textContent = `${name} — Password is reused`;
                    resultsElement.appendChild(item);
                });
            }
        } catch (error) {
            resultsElement.textContent = error.message || "Unable to contact the server.";
        } finally {
            scanButton.disabled = false;
        }
    });
});
