(function () {
  const isLocalHost = ["localhost", "127.0.0.1", ""].includes(window.location.hostname);
  const storedApiBase = window.localStorage.getItem("airs_api_base_url");
  // Production Render backend URL can be configured here or via Settings
  const defaultProdApi = "https://airs-backend.onrender.com";

  window.AIRS_CONFIG = {
    API_BASE_URL: storedApiBase || (isLocalHost ? "http://127.0.0.1:5000" : defaultProdApi),
    APP_NAME: "Automated Incident Response System (AIRS)",
  };
})();
