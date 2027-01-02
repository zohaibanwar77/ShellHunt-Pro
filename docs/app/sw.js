/* ShellHunt-Pro PWA service worker — auto-update, no reinstall.
   Network-first so the installed app always gets the latest version;
   cache is only an offline fallback. A new published version shows an
   "Update available — Refresh" notice in the app; tapping it activates
   the new worker (SKIP_WAITING) and reloads once. */
var CACHE = "shellhunt-app-v6.3.1-drag1";
var ASSETS = ["./index.html", "./manifest.webmanifest", "./icon.svg", "./icon-192.png", "./icon-512.png"];
self.addEventListener("install", function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(ASSETS); }).catch(function () {}));
});
self.addEventListener("message", function (e) {
  if (e.data && e.data.type === "SKIP_WAITING") self.skipWaiting();
});
self.addEventListener("activate", function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE; })
      .map(function (k) { return caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener("fetch", function (e) {
  if (e.request.method !== "GET") return; /* API scans always live */
  e.respondWith(fetch(e.request).then(function (r) {
    if (r && r.ok) {
      var copy = r.clone();
      caches.open(CACHE).then(function (c) { c.put(e.request, copy); }).catch(function () {});
    }
    return r;
  }).catch(function () {
    return caches.match(e.request).then(function (hit) { return hit || caches.match("./index.html"); });
  }));
});
