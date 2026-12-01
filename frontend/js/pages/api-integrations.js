(function () {
  const { request, showToast, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  async function loadStatus(verify = false) {
    try {
      const data = await request(`/api/integrations/status${verify ? "?verify=true" : ""}`);
      const ab = data.integrations.abuseipdb;
      const tg = data.integrations.telegram;

      document.getElementById("integrations-cards").innerHTML = `
        <div class="col-lg-6">
          <div class="soc-card h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
              <h5 class="text-white mb-0"><i class="bi bi-globe2 text-info me-2"></i>AbuseIPDB API v2</h5>
              <span class="badge ${ab.configured ? "bg-success" : "bg-warning text-dark"}">
                ${ab.configured ? "Configured" : "Not Configured"}
              </span>
            </div>
            <ul class="list-unstyled small mb-3">
              <li class="mb-2"><span class="text-secondary">Endpoint:</span> <code>${escapeHtml(ab.endpoint)}</code></li>
              <li class="mb-2"><span class="text-secondary">API Key Preview:</span> <code>${escapeHtml(ab.key_preview || "Not set")}</code></li>
              <li class="mb-2"><span class="text-secondary">Live API Lookups:</span> <strong>${ab.total_live_checks}</strong></li>
              <li class="mb-2"><span class="text-secondary">Demo Fallback Lookups:</span> <strong>${ab.total_demo_checks}</strong></li>
              <li class="mb-2"><span class="text-secondary">Recorded API Failures:</span> <strong class="text-danger">${ab.api_failure_count}</strong></li>
              <li><span class="text-secondary">Last Live Check:</span> ${formatDateTime(ab.last_live_check_at)}</li>
            </ul>
            <a href="./threat-intelligence.html" class="btn btn-outline-info btn-sm">Open Threat Intelligence Lookup</a>
          </div>
        </div>

        <div class="col-lg-6">
          <div class="soc-card h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
              <h5 class="text-white mb-0"><i class="bi bi-telegram text-primary me-2"></i>Telegram Bot API</h5>
              <span class="badge ${tg.configured ? "bg-success" : "bg-warning text-dark"}">
                ${tg.configured ? "Configured" : "Not Configured"}
              </span>
            </div>
            <ul class="list-unstyled small mb-3">
              <li class="mb-2"><span class="text-secondary">Bot Token Preview:</span> <code>${escapeHtml(tg.token_preview || "Not set")}</code></li>
              <li class="mb-2"><span class="text-secondary">Chat ID Preview:</span> <code>${escapeHtml(tg.chat_id_preview || "Not set")}</code></li>
              <li class="mb-2"><span class="text-secondary">Messages Sent:</span> <strong class="text-success">${tg.total_sent}</strong></li>
              <li class="mb-2"><span class="text-secondary">Delivery Failures:</span> <strong class="text-danger">${tg.total_failed}</strong></li>
              <li><span class="text-secondary">Last Sent At:</span> ${formatDateTime(tg.last_sent_at)}</li>
            </ul>
            ${
              tg.live_bot_check
                ? `<div class="alert ${tg.live_bot_check.ok ? "alert-success" : "alert-danger"} py-2 small">
                    ${
                      tg.live_bot_check.ok
                        ? `Verified Bot: @${escapeHtml(tg.live_bot_check.bot_username)} (${escapeHtml(tg.live_bot_check.bot_name)})`
                        : `Verification failed: ${escapeHtml(tg.live_bot_check.error)}`
                    }
                   </div>`
                : ""
            }
            <button id="btn-verify-tg" class="btn btn-outline-primary btn-sm">Verify Telegram Bot Connection</button>
          </div>
        </div>`;

      document.getElementById("btn-verify-tg").addEventListener("click", () => loadStatus(true));
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("integrations", "API Integrations (AbuseIPDB & Telegram)");
    if (user) await loadStatus(false);
  });
})();
