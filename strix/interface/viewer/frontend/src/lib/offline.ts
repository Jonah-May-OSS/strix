// Only the standalone Rust server marks its embedded document as offline.
// A URL fragment stays out of HTTP requests. Keep the capability tab-local
// across refreshes and send it exclusively to same-origin viewer APIs.
export const offline = document.documentElement.hasAttribute("data-offline");

function sessionToken(): string {
  if (!offline) return "";
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (token) {
    sessionStorage.setItem("strix.offline.token", token);
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem("strix.offline.token") ?? "";
}

const token = sessionToken();

export function viewerHeaders(): Record<string, string> {
  return token ? { Authorization: `Bearer ${token}` } : {};
}
