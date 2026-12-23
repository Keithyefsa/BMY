// BMY service worker: caches the app shell so BMY opens instantly and installs as an app.
// Business data is never cached: calls to the API always go to the network.
const CACHE = "bmy-shell-v10";
const SHELL = ["./", "./index.html", "./manifest.json", "./yefsatech-icon-192.png", "./yefsatech-icon-512.png", "./y-icon-192.png", "./y-icon-512.png", "./y-icon-maskable-512.png", "./y-icon-apple.png", "./bmy-share-preview.jpg"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", e => {
  const req = e.request;
  const url = new URL(req.url);
  // Only handle our own files. The API and fonts are on other origins and are left alone.
  if (req.method !== "GET" || url.origin !== self.location.origin) return;
  // Network first so updates appear straight away; fall back to the cached shell offline.
  e.respondWith(
    fetch(req)
      .then(res => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then(c => c.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req).then(hit => hit || caches.match("./index.html")))
  );
});
