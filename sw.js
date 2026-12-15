(function runChmodMapServiceWorker() {
  'use strict';

  const CACHE_NAME = 'chmodmap-v1';
  const ASSETS = [
    './',
    './index.html',
    './styles.css',
    './src/chmod_engine.js',
    './src/app.js',
    './manifest.webmanifest',
    './icon.svg'
  ];

  self.addEventListener('install', function onInstall(event) {
    event.waitUntil(
      caches.open(CACHE_NAME).then(function cacheAssets(cache) {
        return cache.addAll(ASSETS);
      }).then(function skipWaiting() {
        return self.skipWaiting();
      })
    );
  });

  self.addEventListener('activate', function onActivate(event) {
    event.waitUntil(
      caches.keys().then(function removeOldCaches(keys) {
        return Promise.all(keys.map(function removeKey(key) {
          if (key !== CACHE_NAME) return caches.delete(key);
          return Promise.resolve(false);
        }));
      }).then(function claimClients() {
        return self.clients.claim();
      })
    );
  });

  self.addEventListener('fetch', function onFetch(event) {
    if (event.request.method !== 'GET') return;
    const requestUrl = new URL(event.request.url);
    if (requestUrl.origin !== self.location.origin) return;

    event.respondWith(
      caches.match(event.request).then(function cachedResponse(cached) {
        const networkFetch = fetch(event.request).then(function updateCache(response) {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then(function writeCache(cache) {
              cache.put(event.request, copy);
            });
          }
          return response;
        }).catch(function networkFailed() {
          return cached;
        });
        return cached || networkFetch;
      })
    );
  });
})();
