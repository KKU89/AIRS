(function () {
  const { getPrefix, getToken, getUser, clearAuth, request, escapeHtml } = window.AIRS_API;

  const NAV_ITEMS = [
    { id: "overview", label: "Overview", icon: "bi-speedometer2", href: "/index.html" },
    { id: "alerts", label: "Alerts", icon: "bi-exclamation-triangle", href: "/pages/alerts.html" },
    { id: "incidents", label: "Incidents", icon: "bi-shield-exclamation", href: "/pages/incidents.html" },
    { id: "threat", label: "Threat Intelligence", icon: "bi-globe2", href: "/pages/threat-intelligence.html" },
    { id: "responses", label: "Response Management", icon: "bi-lightning-charge", href: "/pages/response-management.html" },
    { id: "blocked", label: "Blocked IPs", icon: "bi-slash-circle", href: "/pages/blocked-ips.html" },
    { id: "notifications", label: "Notifications", icon: "bi-bell", href: "/pages/notifications.html", badgeId: "nav-notif-badge" },
    { id: "audit", label: "Audit Logs", icon: "bi-journal-text", href: "/pages/audit-logs.html" },
    { id: "integrations", label: "API Integrations", icon: "bi-plug", href: "/pages/api-integrations.html" },
    { id: "policies", label: "Response Policies", icon: "bi-sliders", href: "/pages/response-policies.html" },
    { id: "users", label: "User Management", icon: "bi-people", href: "/pages/user-management.html", adminOnly: true },
    { id: "settings", label: "Settings", icon: "bi-gear", href: "/pages/settings.html" },
  ];

  async function initLayout(activePageId, pageTitle) {
    const prefix = getPrefix();
    if (!getToken()) {
      window.location.href = `${prefix}/login.html`;
      return null;
    }

    let user = getUser();
    try {
      const me = await request("/api/auth/me");
      user = me.user;
      window.localStorage.setItem("airs_user", JSON.stringify(user));
    } catch (_err) {
      return null;
    }

    const sidebarEl = document.getElementById("airs-sidebar");
    const topbarEl = document.getElementById("airs-topbar");

    if (sidebarEl) {
      const navHtml = NAV_ITEMS.filter((item) => !item.adminOnly || user.role === "admin")
        .map((item) => {
          const isActive = item.id === activePageId ? "active" : "";
          const badgeHtml = item.badgeId
            ? `<span id="${item.badgeId}" class="badge bg-primary rounded-pill d-none">0</span>`
            : "";
          return `
            <a class="airs-nav-link ${isActive}" href="${prefix}${item.href}">
              <span class="airs-nav-label">
                <i class="bi ${item.icon}"></i>
                <span>${item.label}</span>
              </span>
              ${badgeHtml}
            </a>`;
        })
        .join("");

      sidebarEl.innerHTML = `
        <div class="airs-brand">
          <div class="airs-brand-icon">AI</div>
          <div>
            <div class="fw-bold text-white lh-sm">AIRS SOC</div>
            <small class="text-secondary" style="font-size:0.72rem;">Incident Response</small>
          </div>
        </div>
        <nav class="airs-nav">
          ${navHtml}
          <hr class="border-secondary opacity-25 my-2">
          <a class="airs-nav-link text-danger" id="airs-logout-btn">
            <span class="airs-nav-label">
              <i class="bi bi-box-arrow-right"></i>
              <span>Logout</span>
            </span>
          </a>
        </nav>
      `;
    }

    if (topbarEl) {
      topbarEl.innerHTML = `
        <div class="d-flex align-items-center gap-3">
          <button class="btn btn-sm btn-outline-secondary d-lg-none" id="airs-mobile-menu">
            <i class="bi bi-list"></i>
          </button>
          <div>
            <h5 class="mb-0 fw-semibold text-white">${escapeHtml(pageTitle)}</h5>
          </div>
        </div>
        <div class="d-flex align-items-center gap-3">
          <span id="topbar-mode-pill" class="badge badge-mode-sim">Mode: Simulation</span>
          <div class="d-flex align-items-center gap-2">
            <span class="text-secondary small d-none d-sm-inline">${escapeHtml(user.username)}</span>
            <span class="badge ${user.role === "admin" ? "bg-primary" : "bg-info text-dark"} text-uppercase">${escapeHtml(user.role)}</span>
          </div>
        </div>
      `;
    }

    const mobileBtn = document.getElementById("airs-mobile-menu");
    if (mobileBtn && sidebarEl) {
      mobileBtn.addEventListener("click", () => sidebarEl.classList.toggle("open"));
    }

    const logoutBtn = document.getElementById("airs-logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        try {
          await request("/api/auth/logout", { method: "POST", skipAuthRedirect: true });
        } catch (_err) {
          // ignore network errors during logout
        } finally {
          clearAuth();
          window.location.href = `${prefix}/login.html`;
        }
      });
    }

    // Load unread notifications count & response mode pill
    try {
      const [notifRes, settingsRes] = await Promise.all([
        request("/api/notifications?per_page=1"),
        request("/api/settings"),
      ]);
      const badge = document.getElementById("nav-notif-badge");
      if (badge && notifRes.unread_count > 0) {
        badge.textContent = notifRes.unread_count;
        badge.classList.remove("d-none");
      }
      const modePill = document.getElementById("topbar-mode-pill");
      if (modePill && settingsRes.response_mode) {
        const isSim = settingsRes.response_mode === "simulation";
        modePill.textContent = isSim ? "Mode: Simulation" : "Mode: Real (Authorized)";
        modePill.className = `badge ${isSim ? "badge-mode-sim" : "bg-danger"}`;
      }
    } catch (_err) {
      // non-fatal
    }

    return user;
  }

  window.AIRS_LAYOUT = { initLayout };
})();
