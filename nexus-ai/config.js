/* One place to set the backend address.
 * - Matches the page's localhost/127.0.0.1 hostname so SameSite=Lax session cookies & SSE work reliably.
 * - Default port mapping: frontend :5500 -> backend :8000, preview :5502 -> backend :8002.
 * - Optional override via ?api=http://127.0.0.1:PORT/api/v1 (restricted strictly to localhost / 127.0.0.1).
 */
(function () {
  if (window.NEXUS_API) return;
  const host = (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1")
    ? window.location.hostname
    : "127.0.0.1";
  const defaultPort = window.location.port === "5502" ? "8002" : "8000";
  let resolved = `http://${host}:${defaultPort}/api/v1`;
  try {
    const param = new URLSearchParams(window.location.search).get("api");
    if (param && /^http:\/\/(localhost|127\.0\.0\.1):\d+\/api\/v1\/?$/.test(param)) {
      resolved = param.replace(/\/$/, "");
    }
  } catch (_e) {
    /* ignore malformed query strings */
  }
  window.NEXUS_API = resolved;
})();
