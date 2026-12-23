const elements = {
    uploadForm: document.querySelector("#upload-form"),
    uploadButton: document.querySelector("#upload-button"),
    uploadMessage: document.querySelector("#upload-message"),
    logFile: document.querySelector("#log-file"),
    logYear: document.querySelector("#log-year"),
    totalEvents: document.querySelector("#total-events"),
    failedEvents: document.querySelector("#failed-events"),
    successfulEvents: document.querySelector("#successful-events"),
    totalAlerts: document.querySelector("#total-alerts"),
    alertsTable: document.querySelector("#alerts-table"),
    alertsEmpty: document.querySelector("#alerts-empty"),
    eventsTable: document.querySelector("#events-table"),
    eventsEmpty: document.querySelector("#events-empty"),
    severityFilter: document.querySelector("#severity-filter"),
    alertStatusFilter: document.querySelector("#alert-status-filter"),
    resultFilter: document.querySelector("#result-filter"),
    ipFilter: document.querySelector("#ip-filter"),
    applyEventFilters: document.querySelector("#apply-event-filters"),
    alertsCsv: document.querySelector("#alerts-csv"),
    alertsJson: document.querySelector("#alerts-json"),
    eventsCsv: document.querySelector("#events-csv"),
    eventsJson: document.querySelector("#events-json"),
};
const csrfToken = document.cookie
    .split("; ")
    .find((item) => item.startsWith("threatlens_csrf="))
    ?.split("=")[1] || "";

function createCell(value, className = "") {
    const cell = document.createElement("td");
    if (className) {
        const badge = document.createElement("span");
        badge.className = `badge ${className}`;
        badge.textContent = value;
        cell.append(badge);
    } else {
        cell.textContent = value;
    }
    return cell;
}

function formatTimestamp(value) {
    return new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "medium",
    }).format(new Date(value));
}

async function fetchJson(url, options = {}) {
    if (options.method && options.method !== "GET") {
        options.headers = {...options.headers, "X-CSRF-Token": csrfToken};
    }
    const response = await fetch(url, options);
    if (!response.ok) {
        let message = `Request failed with status ${response.status}.`;
        try {
            const body = await response.json();
            message = body.detail || message;
        } catch {
            // Keep the status-based message when the response is not JSON.
        }
        throw new Error(message);
    }
    return response.json();
}

function renderEvents(events) {
    elements.eventsTable.replaceChildren();
    elements.eventsEmpty.style.display = events.length ? "none" : "block";

    for (const event of events) {
        const row = document.createElement("tr");
        row.append(
            createCell(formatTimestamp(event.timestamp)),
            createCell(event.result, event.result),
            createCell(event.username),
            createCell(`${event.source_ip}:${event.source_port}`),
            createCell(event.hostname),
            createCell(event.protocol),
        );
        elements.eventsTable.append(row);
    }
}

function renderAlerts(alerts) {
    elements.alertsTable.replaceChildren();
    elements.alertsEmpty.style.display = alerts.length ? "none" : "block";

    alerts.forEach((alert, index) => {
        const article = document.createElement("article");
        article.className = "finding";
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.className = "finding-row";
        const number = document.createElement("span");
        number.className = "finding-number";
        number.textContent = String(index + 1).padStart(2, "0");
        const content = document.createElement("span");
        const title = document.createElement("span");
        title.className = "finding-title";
        title.textContent = alert.title;
        const meta = document.createElement("span");
        meta.className = "finding-meta";
        meta.textContent = `${alert.source_ip} · ${alert.usernames.join(", ")} · first seen ${formatTimestamp(alert.started_at)}`;
        const chips = document.createElement("span");
        chips.className = "chips";
        for (const [value, severity] of [[alert.severity, true], [alert.status, false], [`rule: ${alert.alert_type}`, false]]) {
            const chip = document.createElement("span");
            chip.className = severity && ["high", "medium", "low"].includes(value)
                ? `chip severity ${value}`
                : severity ? "chip severity" : "chip";
            chip.textContent = value;
            chips.append(chip);
        }
        content.append(title, meta, chips);
        const count = document.createElement("span");
        count.className = "finding-count";
        count.textContent = `${alert.event_count} attempts`;
        summary.append(number, content, count);
        const detail = document.createElement("div");
        detail.className = "finding-detail";
        const description = document.createElement("p");
        description.textContent = alert.description;
        detail.append(description, createAlertActionCell(alert));
        details.append(summary, detail);
        article.append(details);
        elements.alertsTable.append(article);
    });
}

function createAlertActionCell(alert) {
    const cell = document.createElement("div");
    cell.className = "actions";
    const button = document.createElement("button");
    const historyButton = document.createElement("button");
    const historyList = document.createElement("div");
    const explainButton = document.createElement("button");
    const explanation = document.createElement("div");
    const nextState = {
        open: "acknowledged",
        acknowledged: "resolved",
        resolved: "open",
    }[alert.status];
    const label = {
        open: "Acknowledge",
        acknowledged: "Resolve",
        resolved: "Reopen",
    }[alert.status];

    button.type = "button";
    button.className = "table-action";
    button.textContent = label;
    button.addEventListener("click", async () => {
        const note = window.prompt(
            `Optional investigation note for ${label.toLowerCase()}:`,
            "",
        );
        if (note === null) {
            return;
        }
        button.disabled = true;
        try {
            await fetchJson(`/api/alerts/${alert.id}/status`, {
                method: "PATCH",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({status: nextState, note: note || null}),
            });
            await refreshDashboard();
        } catch (error) {
            elements.uploadMessage.textContent = error.message;
            button.disabled = false;
        }
    });
    historyButton.type = "button";
    historyButton.className = "table-action";
    historyButton.textContent = "History";
    historyList.className = "alert-history";
    historyButton.addEventListener("click", async () => {
        historyButton.disabled = true;
        try {
            const history = await fetchJson(`/api/alerts/${alert.id}/history`);
            historyList.replaceChildren();
            if (!history.length) {
                historyList.textContent = "No investigation history yet.";
            }
            for (const entry of history) {
                const item = document.createElement("p");
                const transition =
                    `${entry.previous_status} → ${entry.new_status}`;
                item.textContent =
                    `${formatTimestamp(entry.occurred_at)} · ` +
                    `${entry.actor_username} · ${transition}` +
                    `${entry.note ? ` · ${entry.note}` : ""}`;
                historyList.append(item);
            }
            historyList.hidden = false;
        } catch (error) {
            elements.uploadMessage.textContent = error.message;
        } finally {
            historyButton.disabled = false;
        }
    });
    explainButton.type = "button";
    explainButton.className = "table-action";
    explainButton.textContent = "Explain with AI";
    explanation.className = "alert-history";
    explainButton.addEventListener("click", async () => {
        if (!window.confirm("Send this alert's IP address, targeted account names, timing, count, and detection rule to OpenAI for an AI-generated explanation?")) return;
        explainButton.disabled = true;
        try {
            const result = await fetchJson(`/api/alerts/${alert.id}/explanation`, {method: "POST"});
            explanation.replaceChildren();
            for (const text of [result.disclaimer, result.summary, ...result.analyst_checks]) {
                const paragraph = document.createElement("p");
                paragraph.textContent = text;
                explanation.append(paragraph);
            }
        } catch (error) {
            explanation.textContent = error.message;
        } finally {
            explainButton.disabled = false;
        }
    });
    cell.append(button, historyButton, explainButton, historyList, explanation);
    return cell;
}

async function loadEvents() {
    const parameters = new URLSearchParams({limit: "1000"});
    if (elements.resultFilter.value) {
        parameters.set("result", elements.resultFilter.value);
    }
    if (elements.ipFilter.value.trim()) {
        parameters.set("source_ip", elements.ipFilter.value.trim());
    }

    const events = await fetchJson(`/api/events?${parameters}`);
    const reportParameters = new URLSearchParams(parameters);
    reportParameters.delete("limit");
    const query = reportParameters.toString();
    elements.eventsCsv.href = `/api/reports/events.csv${query ? `?${query}` : ""}`;
    elements.eventsJson.href = `/api/reports/events.json${query ? `?${query}` : ""}`;
    renderEvents(events);
    return events;
}

async function loadAlerts() {
    const parameters = new URLSearchParams({limit: "1000"});
    if (elements.severityFilter.value) {
        parameters.set("severity", elements.severityFilter.value);
    }
    if (elements.alertStatusFilter.value) {
        parameters.set("status", elements.alertStatusFilter.value);
    }

    const alerts = await fetchJson(`/api/alerts?${parameters}`);
    const reportParameters = new URLSearchParams(parameters);
    reportParameters.delete("limit");
    const query = reportParameters.toString();
    elements.alertsCsv.href = `/api/reports/alerts.csv${query ? `?${query}` : ""}`;
    elements.alertsJson.href = `/api/reports/alerts.json${query ? `?${query}` : ""}`;
    renderAlerts(alerts);
    return alerts;
}

async function refreshDashboard() {
    setChartState("loading");
    try {
        const [allEvents, allAlerts] = await Promise.all([
            fetchJson("/api/events?limit=1000"),
            fetchJson("/api/alerts?limit=1000"),
        ]);
        const failures = allEvents.filter((event) => event.result === "failure").length;
        const highOpen = allAlerts.filter((alert) => alert.status === "open" && alert.severity === "high").length;
        document.querySelector("#verdict").textContent = `${failures} failed login${failures === 1 ? "" : "s"}. ${highOpen} open high-severity alert${highOpen === 1 ? "" : "s"}.`;
        chartEvents = allEvents;
        setChartState("ready");
        drawChart();
        elements.totalEvents.textContent = String(allEvents.length);
        elements.failedEvents.textContent = String(
            allEvents.filter((event) => event.result === "failure").length,
        );
        elements.successfulEvents.textContent = String(
            allEvents.filter((event) => event.result === "success").length,
        );
        elements.totalAlerts.textContent = String(
            allAlerts.filter((alert) => alert.status !== "resolved").length,
        );
        await Promise.all([loadEvents(), loadAlerts()]);
    } catch (error) {
        setChartState("unavailable");
        elements.uploadMessage.textContent = error.message;
        document.querySelector("#verdict").textContent = "Unable to load authentication activity.";
    }
}

// Buckets cover a rolling interval ending at the time the chart is drawn.
let chartEvents = [];
let chartState = "loading";
let chartRange = "24h";
let chartBuckets = [];
let chartPoints = [];
let chartIndex = 0;
const chartWrap = document.querySelector("#chart-wrap");
const chartReadout = document.querySelector("#chart-readout");
function setChartState(state) {
    chartState = state;
    const ready = state === "ready";
    document.querySelectorAll("[data-range]").forEach((button) => { button.disabled = !ready; });
    chartWrap.setAttribute("aria-disabled", String(!ready));
    if (ready) return;
    chartBuckets = [];
    chartPoints = [];
    const message = state === "loading" ? "Loading chart data…" : "Chart data unavailable.";
    chartReadout.textContent = message;
    chartWrap.setAttribute("aria-valuetext", message);
    document.querySelector("#chart-line").setAttribute("d", "");
    document.querySelector("#chart-area").setAttribute("d", "");
    document.querySelector("#chart-cross").setAttribute("visibility", "hidden");
    document.querySelector("#chart-dot").setAttribute("visibility", "hidden");
    document.querySelector("#chart-start").textContent = "";
    document.querySelector("#chart-end").textContent = "";
}
function drawChart() {
    if (chartState !== "ready") return;
    const hours = {"1h": 1, "6h": 6, "24h": 24, "7d": 168}[chartRange];
    const count = chartRange === "7d" ? 28 : (chartRange === "24h" ? 24 : 12);
    const end = Date.now();
    const start = end - hours * 3600000;
    const width = (end - start) / count;
    chartBuckets = Array.from({length: count}, (_, index) => ({start: start + index * width, end: start + (index + 1) * width, count: 0}));
    for (const event of chartEvents) {
        const time = Date.parse(event.timestamp);
        if (event.result === "failure" && time >= start && time <= end) {
            chartBuckets[Math.min(count - 1, Math.floor((time - start) / width))].count++;
        }
    }
    const max = Math.max(1, ...chartBuckets.map((bucket) => bucket.count));
    chartPoints = chartBuckets.map((bucket, index) => [10 + index * 980 / (count - 1), 190 - bucket.count / max * 170]);
    const path = chartPoints.map(([x, y], index) => `${index ? "L" : "M"}${x} ${y}`).join(" ");
    document.querySelector("#chart-line").setAttribute("d", path);
    document.querySelector("#chart-area").setAttribute("d", `${path} L990 200 L10 200 Z`);
    document.querySelector("#chart-start").textContent = new Date(start).toLocaleString();
    document.querySelector("#chart-end").textContent = new Date(end).toLocaleString();
    chartWrap.setAttribute("aria-valuemax", String(count));
    inspectBucket(0);
}
function inspectBucket(index) {
    chartIndex = Math.max(0, Math.min(chartBuckets.length - 1, index));
    const bucket = chartBuckets[chartIndex];
    const [x, y] = chartPoints[chartIndex];
    const text = `${new Date(bucket.start).toLocaleString()} – ${new Date(bucket.end).toLocaleString()}: ${bucket.count} failed logins`;
    chartReadout.textContent = text;
    chartWrap.setAttribute("aria-valuenow", String(chartIndex + 1));
    chartWrap.setAttribute("aria-valuetext", text);
    const cross = document.querySelector("#chart-cross");
    cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
    const dot = document.querySelector("#chart-dot");
    dot.setAttribute("cx", x); dot.setAttribute("cy", y); dot.setAttribute("visibility", "visible");
}
function inspectPointer(event) {
    if (!chartBuckets.length) return;
    const rect = chartWrap.getBoundingClientRect();
    inspectBucket(Math.round(((event.clientX - rect.left) / rect.width * 1000 - 10) / 980 * (chartBuckets.length - 1)));
}
chartWrap.addEventListener("pointerdown", inspectPointer);
chartWrap.addEventListener("pointermove", inspectPointer);
chartWrap.addEventListener("keydown", (event) => {
    if (!chartBuckets.length) return;
    const positions = {ArrowLeft: chartIndex - 1, ArrowDown: chartIndex - 1, ArrowRight: chartIndex + 1, ArrowUp: chartIndex + 1, Home: 0, End: chartBuckets.length - 1};
    if (event.key in positions) { event.preventDefault(); inspectBucket(positions[event.key]); }
});
document.querySelectorAll("[data-range]").forEach((button) => button.addEventListener("click", () => {
    chartRange = button.dataset.range;
    document.querySelectorAll("[data-range]").forEach((item) => item.setAttribute("aria-pressed", String(item === button)));
    drawChart();
}));

elements.uploadForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!elements.logFile.files.length) {
        elements.uploadMessage.textContent = "Select a log file first.";
        return;
    }

    const formData = new FormData();
    formData.append("file", elements.logFile.files[0]);
    const yearQuery = elements.logYear.value
        ? `?year=${encodeURIComponent(elements.logYear.value)}`
        : "";

    elements.uploadButton.disabled = true;
    elements.uploadMessage.textContent = "Analyzing log file…";

    try {
        const summary = await fetchJson(`/api/logs/import${yearQuery}`, {
            method: "POST",
            body: formData,
        });
        elements.uploadMessage.textContent =
            `Parsed ${summary.events_parsed} events and saved ` +
            `${summary.events_saved} new records. Generated ` +
            `${summary.alerts_generated} alert(s).`;
        elements.uploadForm.reset();
        await refreshDashboard();
    } catch (error) {
        elements.uploadMessage.textContent = error.message;
    } finally {
        elements.uploadButton.disabled = false;
    }
});

elements.severityFilter.addEventListener("change", loadAlerts);
elements.alertStatusFilter.addEventListener("change", loadAlerts);
elements.applyEventFilters.addEventListener("click", loadEvents);

refreshDashboard();
