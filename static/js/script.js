
document.addEventListener("DOMContentLoaded", function () {

    console.log("CyberShield AI JavaScript loaded.");

    let allSecurityLogs = [];
    let securityChart = null;
    let eventTypeChart = null;
    let safeSuspiciousChart = null;

    const logsBody = document.getElementById("logsBody");

    if (!logsBody) {
        console.error("Security logs table not found.");
        return;
    }

    // LOAD DASHBOARD DATA
    async function loadDashboardData() {
        try {
            const response = await fetch("/api/logs");

            if (!response.ok) {
                throw new Error("Unable to load security logs.");
            }

            const result = await response.json();

            allSecurityLogs = Array.isArray(result)
                ? result
                : (result.logs || []);

            displaySecurityLogs(allSecurityLogs);
            updateDashboardStats(allSecurityLogs);
            updateAnalytics(allSecurityLogs);
            updateAlerts(allSecurityLogs);
            displayRecentActivity(allSecurityLogs);
            updateCharts(allSecurityLogs);

        } catch (error) {
            console.error("Dashboard Error:", error);
            logsBody.innerHTML =
                '<tr><td colspan="5">Unable to load security logs.</td></tr>';
        }
    }

    // DISPLAY SECURITY LOGS
    function displaySecurityLogs(logs) {
        logsBody.innerHTML = "";

        if (!logs.length) {
            logsBody.innerHTML =
                '<tr><td colspan="5">No records found.</td></tr>';
            return;
        }

        logs.forEach(log => {
            const row = document.createElement("tr");

            [
                log.timestamp,
                log.ip_address,
                log.event_type,
                log.status,
                log.severity
            ].forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "";
                row.appendChild(cell);
            });

            logsBody.appendChild(row);
        });
    }

    // DASHBOARD STATISTICS
    function updateDashboardStats(logs) {
        const total = logs.length;

        const suspicious = logs.filter(log =>
            String(log.status || "").toLowerCase() === "suspicious"
        ).length;

        document.getElementById("totalEvents").textContent = total;
        document.getElementById("suspiciousActivities").textContent = suspicious;
        document.getElementById("systemStatus").textContent = "Online";
    }

    // ANALYTICS
    function updateAnalytics(logs) {
        const safe = logs.filter(log =>
            String(log.status || "").toLowerCase() === "safe"
        ).length;

        const suspicious = logs.filter(log =>
            String(log.status || "").toLowerCase() === "suspicious"
        ).length;

        document.getElementById("analyticsTotal").textContent = logs.length;
        document.getElementById("analyticsSafe").textContent = safe;
        document.getElementById("analyticsSuspicious").textContent = suspicious;
    }

    // SECURITY ALERTS
    function updateAlerts(logs) {
        const alertList = document.getElementById("securityAlertsList");
        const totalElement = document.getElementById("totalAlerts");
        const pendingElement = document.getElementById("pendingAlerts");
        const reviewedElement = document.getElementById("reviewedAlerts");

        if (!alertList) return;

        const alerts = logs.filter(log =>
            String(log.status || "").toLowerCase() === "suspicious"
        );

        let reviewedIds = [];

        try {
            reviewedIds = JSON.parse(
                localStorage.getItem("cyberShieldReviewedAlerts") || "[]"
            );

            if (!Array.isArray(reviewedIds)) reviewedIds = [];
        } catch (error) {
            reviewedIds = [];
        }

        function getAlertId(alert) {
            return [
                alert.timestamp,
                alert.ip_address,
                alert.event_type
            ].join("|");
        }

        const reviewedCount = alerts.filter(alert =>
            reviewedIds.includes(getAlertId(alert))
        ).length;

        if (totalElement) totalElement.textContent = alerts.length;
        if (reviewedElement) reviewedElement.textContent = reviewedCount;

        if (pendingElement) {
            pendingElement.textContent = alerts.length - reviewedCount;
        }

        alertList.innerHTML = "";

        alerts.forEach(alert => {
            const alertId = getAlertId(alert);
            const isReviewed = reviewedIds.includes(alertId);

            const item = document.createElement("div");
            item.className = "alert-card";

            const heading = document.createElement("h3");
            heading.textContent = "Suspicious Activity";

            const details = document.createElement("p");
            details.textContent =
                "IP: " + alert.ip_address +
                " | Event: " + alert.event_type +
                " | Severity: " + alert.severity;

            const button = document.createElement("button");
            button.textContent = isReviewed
                ? "Reviewed"
                : "Mark as Reviewed";

            button.disabled = isReviewed;

            button.addEventListener("click", function () {
                if (reviewedIds.includes(alertId)) return;

                reviewedIds.push(alertId);

                localStorage.setItem(
                    "cyberShieldReviewedAlerts",
                    JSON.stringify(reviewedIds)
                );

                updateAlerts(logs);
            });

            item.appendChild(heading);
            item.appendChild(details);
            item.appendChild(button);

            alertList.appendChild(item);
        });
    }

    // RECENT ACTIVITY
    function displayRecentActivity(logs) {
        const body = document.getElementById("recentActivityBody");

        if (!body) return;

        body.innerHTML = "";

        logs.slice(-5).reverse().forEach(log => {
            const row = document.createElement("tr");

            [
                log.timestamp,
                log.ip_address,
                log.event_type,
                log.status,
                log.severity
            ].forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "";
                row.appendChild(cell);
            });

            body.appendChild(row);
        });
    }

    // CHARTS
    function updateCharts(logs) {
        if (typeof Chart === "undefined") {
            console.error("Chart.js is not loaded.");
            return;
        }

        const safe = logs.filter(log =>
            String(log.status || "").toLowerCase() === "safe"
        ).length;

        const suspicious = logs.filter(log =>
            String(log.status || "").toLowerCase() === "suspicious"
        ).length;

        const eventCounts = {};

        logs.forEach(log => {
            const type = log.event_type || "Unknown";
            eventCounts[type] = (eventCounts[type] || 0) + 1;
        });

        const securityCanvas = document.getElementById("securityChart");
        const eventCanvas = document.getElementById("eventTypeChart");
        const statusCanvas = document.getElementById("safeSuspiciousChart");

        if (securityChart) securityChart.destroy();
        if (eventTypeChart) eventTypeChart.destroy();
        if (safeSuspiciousChart) safeSuspiciousChart.destroy();

        if (securityCanvas) {
            securityChart = new Chart(securityCanvas, {
                type: "bar",
                data: {
                    labels: ["Safe", "Suspicious"],
                    datasets: [{
                        label: "Security Events",
                        data: [safe, suspicious],
                        backgroundColor: ["#28a745", "#dc3545"]
                    }]
                },
                options: { responsive: true }
            });
        }

        if (eventCanvas) {
            eventTypeChart = new Chart(eventCanvas, {
                type: "bar",
                data: {
                    labels: Object.keys(eventCounts),
                    datasets: [{
                        label: "Event Types",
                        data: Object.values(eventCounts),
                        backgroundColor: "#3498db"
                    }]
                },
                options: { responsive: true }
            });
        }

        if (statusCanvas) {
            safeSuspiciousChart = new Chart(statusCanvas, {
                type: "doughnut",
                data: {
                    labels: ["Safe", "Suspicious"],
                    datasets: [{
                        data: [safe, suspicious],
                        backgroundColor: ["#28a745", "#dc3545"]
                    }]
                },
                options: { responsive: true }
            });
        }
    }

    // SEARCH SECURITY EVENTS
    window.searchSecurityEvents = function () {
        const input = document.getElementById("searchInput");
        const query = input.value.toLowerCase().trim();

        const filtered = allSecurityLogs.filter(log =>
            Object.values(log).some(value =>
                String(value).toLowerCase().includes(query)
            )
        );

        displaySecurityLogs(filtered);
    };

    const searchInput = document.getElementById("searchInput");

    if (searchInput) {
        searchInput.addEventListener("input", searchSecurityEvents);
    }

    // IP ADDRESS SEARCH
    const ipButton = document.getElementById("ipSearchButton");
    const ipInput = document.getElementById("ipSearchInput");
    const ipResults = document.getElementById("ipSearchResults");
    const ipClear = document.getElementById("ipClearButton");

    if (ipButton && ipInput && ipResults) {
        ipButton.addEventListener("click", function () {
            const ip = ipInput.value.trim();

            ipResults.innerHTML = "";

            if (!ip) {
                ipResults.textContent = "Please enter an IP address.";
                return;
            }

            const matches = allSecurityLogs.filter(log =>
                String(log.ip_address || "").includes(ip)
            );

            if (!matches.length) {
                ipResults.textContent = "No matching IP address found.";
                return;
            }

            matches.forEach(log => {
                const item = document.createElement("p");
                item.textContent =
                    log.ip_address + " | " +
                    log.event_type + " | " +
                    log.status + " | " +
                    log.severity;

                ipResults.appendChild(item);
            });
        });
    }

    if (ipClear) {
        ipClear.addEventListener("click", function () {
            if (ipInput) ipInput.value = "";
            if (ipResults) ipResults.innerHTML = "";
        });
    }

    // CSV EXPORT
    const downloadButton = document.getElementById("downloadReport");

    if (downloadButton) {
        downloadButton.addEventListener("click", function () {
            window.location.href = "/api/export";
        });
    }

    // START DASHBOARD
    loadDashboardData();

});
