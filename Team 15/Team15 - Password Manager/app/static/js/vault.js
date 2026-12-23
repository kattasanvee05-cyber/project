document.addEventListener("DOMContentLoaded", function () {
    const vaultList = document.getElementById("vaultList");
    const searchInput = document.getElementById("searchVault");
    const emptyVault = document.getElementById("emptyVault");
    const editModal = document.getElementById("editPasswordModal");
    const editForm = document.getElementById("editPasswordForm");
    const message = document.createElement("p");
    message.className = "form-message";
    vaultList.before(message);

    let credentials = [];
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

    async function api(url, options = {}) {
        const headers = {
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            ...options.headers
        };
        if (options.method && options.method !== "GET") headers["X-CSRFToken"] = csrfToken;
        const response = await fetch(url, { ...options, headers });
        const body = await response.json();
        if (!response.ok || !body.ok) throw new Error(body.error || "Request failed.");
        return body;
    }

    function closeEditModal() {
        editModal.style.display = "none";
        editForm.reset();
    }

    document.getElementById("closeEditModal").addEventListener("click", closeEditModal);
    document.getElementById("cancelEditModal").addEventListener("click", closeEditModal);
    editModal.addEventListener("click", event => {
        if (event.target === editModal) closeEditModal();
    });

    async function openEditModal(credential) {
        try {
            const result = await api(`/vault/credentials/${credential.id}/reveal`);
            const record = result.credential;
            document.getElementById("editCredentialId").value = credential.id;
            document.getElementById("editSiteName").value = record.name;
            document.getElementById("editSiteUrl").value = record.url || "";
            document.getElementById("editUsername").value = record.username;
            document.getElementById("editPassword").value = record.password;
            document.getElementById("editNotes").value = record.notes || "";
            editForm.action = `/vault/credentials/${credential.id}/edit`;
            editModal.style.display = "flex";
        } catch (error) {
            message.textContent = error.message;
        }
    }

    editForm.addEventListener("submit", async event => {
        event.preventDefault();
        try {
            const result = await api(editForm.action, {
                method: "POST",
                body: new FormData(editForm)
            });
            message.textContent = result.message || "Credential updated.";
            closeEditModal();
            await loadCredentials();
        } catch (error) {
            message.textContent = error.message;
        }
    });

    function displayCredentials(searchText = "") {
        vaultList.replaceChildren();
        const filtered = credentials.filter(item =>
            item.name.toLowerCase().includes(searchText) ||
            item.username.toLowerCase().includes(searchText)
        );
        emptyVault.style.display = filtered.length ? "none" : "block";
        if (credentials.length && !filtered.length) {
            emptyVault.querySelector("h3").textContent = "No matching credentials";
            emptyVault.querySelector("p").textContent = "Try another search.";
        } else {
            emptyVault.querySelector("h3").textContent = "Your vault is empty";
            emptyVault.querySelector("p").textContent = "Add passwords from your dashboard.";
        }

        filtered.forEach(credential => {
            const card = document.createElement("article");
            card.className = "credential-card";
            const title = document.createElement("h3");
            title.textContent = credential.name;
            const username = document.createElement("p");
            username.textContent = `Username: ${credential.username}`;
            const passwordLine = document.createElement("p");
            passwordLine.append(document.createTextNode("Password: "));
            const passwordValue = document.createElement("span");
            passwordValue.textContent = "••••••••";
            passwordLine.appendChild(passwordValue);

            const revealButton = document.createElement("button");
            revealButton.type = "button";
            revealButton.textContent = "Show";
            let revealedPassword = null;
            revealButton.addEventListener("click", async () => {
                if (revealedPassword !== null) {
                    revealedPassword = null;
                    passwordValue.textContent = "••••••••";
                    revealButton.textContent = "Show";
                    return;
                }
                try {
                    const result = await api(`/vault/credentials/${credential.id}/reveal`);
                    revealedPassword = result.credential.password;
                    passwordValue.textContent = revealedPassword;
                    revealButton.textContent = "Hide";
                } catch (error) {
                    message.textContent = error.message;
                }
            });

            const copyButton = document.createElement("button");
            copyButton.type = "button";
            copyButton.textContent = "Copy Password";
            copyButton.addEventListener("click", async () => {
                try {
                    const result = await api(`/vault/credentials/${credential.id}/reveal`);
                    await navigator.clipboard.writeText(result.credential.password);
                    copyButton.textContent = "Copied!";
                    window.setTimeout(() => { copyButton.textContent = "Copy Password"; }, 1500);
                } catch (error) {
                    message.textContent = error.message || "Unable to copy the password.";
                }
            });

            const editButton = document.createElement("button");
            editButton.type = "button";
            editButton.textContent = "Edit";
            editButton.addEventListener("click", () => openEditModal(credential));

            const deleteButton = document.createElement("button");
            deleteButton.type = "button";
            deleteButton.textContent = "Delete";
            deleteButton.addEventListener("click", async () => {
                if (!window.confirm("Are you sure you want to delete this credential?")) return;
                try {
                    await api(`/vault/credentials/${credential.id}/delete`, { method: "POST" });
                    await loadCredentials();
                } catch (error) {
                    message.textContent = error.message;
                }
            });

            card.append(title, username, passwordLine, revealButton, copyButton, editButton, deleteButton);
            if (credential.url) {
                const link = document.createElement("a");
                link.href = credential.url;
                link.textContent = credential.url;
                link.target = "_blank";
                link.rel = "noopener noreferrer";
                card.appendChild(link);
            }
            vaultList.appendChild(card);
        });
    }

    async function loadCredentials() {
        const result = await api("/api/credentials");
        credentials = result.credentials;
        displayCredentials(searchInput.value.trim().toLowerCase());
    }

    searchInput.addEventListener("input", () => {
        displayCredentials(searchInput.value.trim().toLowerCase());
    });
    loadCredentials().catch(error => {
        message.textContent = error.message || "Unable to load credentials.";
    });
});
