const CACHE = 'mfs-pwa-v1';
const SHELL = ['./', 'index.html', 'manifest.json', 'icon-192.png', 'icon-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET') return;
  // الـAPI مبيتخزنش أبدًا — لازم يكون دايمًا لايف
  if (u.origin === location.origin && (u.pathname.indexOf('/api') === 0 || /\.php($|\?)/.test(u.pathname))) return;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r).then(res => { const cp = res.clone(); caches.open(CACHE).then(c => c.put('index.html', cp)); return res; }).catch(() => caches.match('index.html')));
    return;
  }
  const fontHost = /fonts\.(googleapis|gstatic)\.com$/.test(u.hostname);
  if (u.origin === location.origin || fontHost) {
    e.respondWith(caches.match(r).then(h => {
      const net = fetch(r).then(res => { if (res && (res.ok || res.type === 'opaque')) { const cp = res.clone(); caches.open(CACHE).then(c => c.put(r, cp)); } return res; }).catch(() => h);
      return h || net;
    }));
  }
});
