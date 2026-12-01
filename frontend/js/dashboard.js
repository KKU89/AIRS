(function () {
  const { request, showToast, severityBadge, statusBadge, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  const charts = {};

  function renderChart(key, canvasId, config) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;
    if (charts[key]) {
      charts[key].destroy();
    }
    charts[key] = new Chart(ctx, config);
  }

  async function loadDashboard() {
    try {
      const data = await request("/api/dashboard/stats");
      const m = data.metrics;
      document.getElementById("m-total-alerts").textContent = m.total_alerts;
      document.getElementById("m-critical-alerts").textContent = m.critical_alerts;
      document.getElementById("m-high-alerts").textContent = m.high_alerts;
      document.getElementById("m-medium-alerts").textContent = m.medium_alerts;
      document.getElementById("m-low-alerts").textContent = m.low_alerts;
      document.getElementById("m-active-incidents").textContent = m.active_incidents;
      document.getElementById("m-blocked-ips").textContent = m.blocked_ips;
      document.getElementById("m-successful-responses").textContent = m.successful_responses;

      const sev = data.charts.alerts_by_severity;
      renderChart("severity", "chart-severity", {
        type: "doughnut",
        data: {
          labels: ["Critical", "High", "Medium", "Low"],
          datasets: [
            {
              data: [sev.Critical || 0, sev.High || 0, sev.Medium || 0, sev.Low || 0],
              backgroundColor: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
              borderColor: "#111a2e",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1" } } },
        },
      });

      const tl = data.charts.alerts_over_time;
      renderChart("timeline", "chart-timeline", {
        type: "line",
        data: {
          labels: tl.labels.map((d) => d.slice(5)),
          datasets: [
            {
              label: "Alerts",
              data: tl.counts,
              borderColor: "#38bdf8",
              backgroundColor: "rgba(56, 189, 248, 0.16)",
              fill: true,
              tension: 0.3,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
            y: { beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
          },
          plugins: { legend: { display: false } },
        },
      });

      const inc = data.charts.incident_status;
      renderChart("incidents", "chart-incidents", {
        type: "bar",
        data: {
          labels: Object.keys(inc),
          datasets: [
            {
              label: "Incidents",
              data: Object.values(inc),
              backgroundColor: ["#ef4444", "#f97316", "#eab308", "#3b82f6", "#22c55e", "#64748b"],
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
            y: { beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
          },
          plugins: { legend: { display: false } },
        },
      });

      const rsp = data.charts.response_stats;
      renderChart("responses", "chart-responses", {
        type: "bar",
        data: {
          labels: Object.keys(rsp),
          datasets: [
            {
              label: "Actions",
              data: Object.values(rsp),
              backgroundColor: ["#eab308", "#38bdf8", "#ef4444", "#3b82f6", "#22c55e", "#dc2626", "#94a3b8"],
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
            y: { beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
          },
          plugins: { legend: { display: false } },
        },
      });

      const alertsBody = document.getElementById("recent-alerts-body");
      if (!data.recent_alerts.length) {
        alertsBody.innerHTML = '<tr><td colspan="5" class="text-center text-secondary py-3">No alerts recorded yet.</td></tr>';
      } else {
        alertsBody.innerHTML = data.recent_alerts
          .map(
            (a) => `
            <tr>
              <td><a href="./pages/alert-details.html?id=${a.id}">${escapeHtml(a.alert_uid)}</a></td>
              <td>${escapeHtml(a.alert_type_label || a.alert_type)}</td>
              <td><code>${escapeHtml(a.source_ip)}</code></td>
              <td>${severityBadge(a.severity)}</td>
              <td>${statusBadge(a.status)}</td>
            </tr>`
          )
          .join("");
      }

      const incBody = document.getElementById("recent-incidents-body");
      if (!data.recent_incidents.length) {
        incBody.innerHTML = '<tr><td colspan="4" class="text-center text-secondary py-3">No incidents recorded yet.</td></tr>';
      } else {
        incBody.innerHTML = data.recent_incidents
          .map(
            (i) => `
            <tr>
              <td><a href="./pages/incident-details.html?id=${i.id}">${escapeHtml(i.incident_uid)}</a></td>
              <td><code>${escapeHtml(i.source_ip)}</code></td>
              <td>${severityBadge(i.severity)}</td>
              <td>${statusBadge(i.status)}</td>
            </tr>`
          )
          .join("");
      }
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("overview", "SOC Overview Dashboard");
    if (!user) return;
    await loadDashboard();

    document.getElementById("btn-gen-demo-alert").addEventListener("click", async () => {
      try {
        const res = await request("/api/alerts/demo", { method: "POST", body: JSON.stringify({}) });
        showToast(`Demo alert ${res.alert.alert_uid} (${res.alert.severity}) created.`, "success");
        await loadDashboard();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
