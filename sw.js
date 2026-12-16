// Service worker: κρατά τα αρχεία της εφαρμογής ώστε να ανοίγει χωρίς σύνδεση.
// Δεν κρατά ποτέ δεδομένα (αυτά είναι κρυπτογραφημένα στο IndexedDB).
const CACHE = "ih-shell-1.1.1";
const FILES = ["./", "index.html", "shell.js", "shell.css", "config.js", "manifest.webmanifest", "icon-192.png", "icon-512.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: "reload" })))).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET" || new URL(req.url).origin !== location.origin) return;
  // Πρώτα το δίκτυο (για να έρχονται οι νέες εκδόσεις), αλλιώς η αποθηκευμένη.
  e.respondWith(
    fetch(req, { cache: "no-cache" }).then((res) => {   // πάντα ελέγχει για νέα έκδοση
      if (res && res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
      return res;
    }).catch(() => caches.match(req, { ignoreSearch: true }).then((r) => r || caches.match("index.html")))
  );
});
