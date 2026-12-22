document.addEventListener("DOMContentLoaded", function () {

    const loginForm = document.getElementById("loginForm");

    if (!loginForm) return;

    loginForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const email = document.getElementById("email").value.trim();
        const password = document.getElementById("password").value;
        const message = document.getElementById("message");

        message.textContent = "Connecting to server...";
        message.style.color = "#00d9ff";

        try {
            const response = await fetch("/login", {
                method: "POST",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                body: new URLSearchParams({ email, password })
            });

            const result = await response.json();

            if (response.ok && result.success) {
                message.textContent = "Login successful!";
                window.location.href = "/dashboard";
            } else {
                message.textContent = result.message || "Login failed.";
                message.style.color = "red";
            }

        } catch (error) {
            console.error(error);
            message.textContent = "Server connection failed.";
            message.style.color = "red";
        }

    });

});