const CACHE = 'sw-uaf-v5';
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(['/mojo_157.html','/poc.html'])).catch(()=>{}).then(()=>self.skipWaiting()));
});
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  if (req.mode === 'navigate') return;
  const net = fetch(req).then(r => { const c = r.clone(); caches.open(CACHE).then(cc=>cc.put(req, c)).catch(()=>{}); return r; }).catch(()=>null);
  const cache = caches.match(req);
  e.respondWith(Promise.race([net, cache]).then(r => r || caches.match(req)));
});
