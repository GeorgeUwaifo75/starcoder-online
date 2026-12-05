// StarCoder Online service worker: keeps the app itself available when there is no connection.
// Data is NEVER cached here: every /api/ request goes to the server (offline sales are queued by the app, not by this file).
const V = "sc-v1", SHELL = ["/", "/static/logo.png", "/static/manifest.webmanifest", "/static/icon-192.png", "/favicon.ico"];
self.addEventListener("install", e => e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== V).map(x => caches.delete(x)))).then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== "GET") return;
  if (u.origin === location.origin) {
    if (u.pathname.startsWith("/api/")) return;                       // data always comes from the server
    if (r.mode === "navigate" || u.pathname === "/") {                // the page: newest from the server, the saved copy when offline
      e.respondWith(fetch(r).then(x => { const c = x.clone(); caches.open(V).then(k => k.put("/", c)); return x; }).catch(() => caches.match("/")));
      return;
    }
    e.respondWith(caches.match(r).then(m => {                         // other app files: saved copy first, refreshed in the background
      const n = fetch(r).then(x => { if (x.ok) { const c = x.clone(); caches.open(V).then(k => k.put(r, c)); } return x; }).catch(() => m);
      return m || n;
    }));
    return;
  }
  if (/cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|gstatic\.com/.test(u.host))   // libraries (charts, Excel, PDF, Firebase): saved after the first load
    e.respondWith(caches.match(r).then(m => m || fetch(r).then(x => { if (x.ok || x.type === "opaque") { const c = x.clone(); caches.open(V).then(k => k.put(r, c)); } return x; })));
});
