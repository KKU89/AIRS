(function () {
  const { request, showToast } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("settings", "System & Security Settings");
    if (!user) return;

    const isAdmin = user.role === "admin";
    if (!isAdmin) {
      document.getElementById("btn-save-thresholds").disabled = true;
      document.getElementById("btn-save-prefs").disabled = true;
    }

    try {
      const data = await request("/api/settings");
      const t = data.rule_thresholds;
      document.getElementById("th-low").value = t.failed_login_low_max;
      document.getElementById("th-med").value = t.failed_login_medium_max;
      document.getElementById("th-high").value = t.failed_login_high_max;
      document.getElementById("th-crit").value = t.failed_login_critical_min;
      document.getElementById("th-ab-high").value = t.abuse_score_high_threshold;
      document.getElementById("th-ab-crit").value = t.abuse_score_critical_threshold;

      const p = data.notification_preferences;
      document.getElementById("pref-crit").checked = p.notify_critical_alert;
      document.getElementById("pref-inc").checked = p.notify_high_incident;
      document.getElementById("pref-app").checked = p.notify_pending_approval;
      document.getElementById("pref-res").checked = p.notify_response_result;
    } catch (err) {
      showToast(err.message, "danger");
    }

    document.getElementById("thresholds-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/settings/rule-thresholds", {
          method: "PUT",
          body: JSON.stringify({
            failed_login_low_max: parseInt(document.getElementById("th-low").value, 10),
            failed_login_medium_max: parseInt(document.getElementById("th-med").value, 10),
            failed_login_high_max: parseInt(document.getElementById("th-high").value, 10),
            failed_login_critical_min: parseInt(document.getElementById("th-crit").value, 10),
            abuse_score_high_threshold: parseInt(document.getElementById("th-ab-high").value, 10),
            abuse_score_critical_threshold: parseInt(document.getElementById("th-ab-crit").value, 10),
          }),
        });
        showToast("Rule engine thresholds updated.", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("notif-prefs-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/settings/notifications", {
          method: "PUT",
          body: JSON.stringify({
            notify_critical_alert: document.getElementById("pref-crit").checked,
            notify_high_incident: document.getElementById("pref-inc").checked,
            notify_pending_approval: document.getElementById("pref-app").checked,
            notify_response_result: document.getElementById("pref-res").checked,
          }),
        });
        showToast("Notification preferences updated.", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/auth/change-password", {
          method: "POST",
          body: JSON.stringify({
            current_password: document.getElementById("pw-current").value,
            new_password: document.getElementById("pw-new").value,
          }),
        });
        e.target.reset();
        showToast("Password updated successfully.", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
