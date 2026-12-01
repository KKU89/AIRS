(function () {
  function getPrefix() {
    return window.location.pathname.includes("/pages/") ? ".." : ".";
  }

  function getToken() {
    return window.localStorage.getItem("airs_token");
  }

  function getUser() {
    try {
      const raw = window.localStorage.getItem("airs_user");
      return raw ? JSON.parse(raw) : null;
    } catch (_err) {
      return null;
    }
  }

  function setAuth(token, user) {
    window.localStorage.setItem("airs_token", token);
    window.localStorage.setItem("airs_user", JSON.stringify(user));
  }

  function clearAuth() {
    window.localStorage.removeItem("airs_token");
    window.localStorage.removeItem("airs_user");
  }

  function showToast(message, type = "info") {
    let container = document.getElementById("airs-toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "airs-toast-container";
      container.className = "toast-container-airs";
      document.body.appendChild(container);
    }

    const colorMap = {
      success: "alert-success",
      danger: "alert-danger",
      warning: "alert-warning",
      info: "alert-info",
    };

    const el = document.createElement("div");
    el.className = `alert ${colorMap[type] || "alert-info"} shadow-lg mb-0 py-2 px-3`;
    el.style.minWidth = "260px";
    el.style.maxWidth = "420px";
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function apiRequest(path, options = {}) {
    const baseUrl = window.AIRS_CONFIG.API_BASE_URL.replace(/\/+$/, "");
    const url = `${baseUrl}${path}`;
    const headers = {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    };

    const token = getToken();
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const resp = await fetch(url, {
      ...options,
      headers,
    });

    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = {};
    }

    if (resp.status === 401 && !options.skipAuthRedirect) {
      clearAuth();
      window.location.href = `${getPrefix()}/login.html`;
      throw new Error(data.error || "Session expired. Please log in again.");
    }

    if (!resp.ok) {
      throw new Error(data.error || `Request failed with HTTP ${resp.status}`);
    }

    return data;
  }

  function formatDateTime(isoStr) {
    if (!isoStr) return "—";
    try {
      return new Date(isoStr).toLocaleString();
    } catch (_err) {
      return isoStr;
    }
  }

  function escapeHtml(text) {
    if (text === null || text === undefined) return "";
    return String(text)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function severityBadge(sev) {
    const safe = escapeHtml(sev || "Low");
    return `<span class="badge badge-sev-${safe}">${safe}</span>`;
  }

  function statusBadge(status) {
    const safe = escapeHtml(status || "Unknown");
    const map = {
      Pending: "bg-warning text-dark",
      Approved: "bg-info text-dark",
      Executing: "bg-primary",
      Successful: "bg-success",
      Resolved: "bg-success",
      Closed: "bg-secondary",
      Failed: "bg-danger",
      Rejected: "bg-danger",
      "Rolled Back": "bg-secondary",
      Open: "bg-danger",
      Investigating: "bg-warning text-dark",
      "Pending Approval": "bg-warning text-dark",
      Responding: "bg-primary",
      New: "bg-info text-dark",
      Validated: "bg-primary",
      Dismissed: "bg-secondary",
    };
    const cls = map[status] || "bg-secondary";
    return `<span class="badge ${cls}">${safe}</span>`;
  }

  window.AIRS_API = {
    getPrefix,
    getToken,
    getUser,
    setAuth,
    clearAuth,
    showToast,
    request: apiRequest,
    formatDateTime,
    escapeHtml,
    severityBadge,
    statusBadge,
  };
})();
