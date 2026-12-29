(function runChmodMapServiceWorker() {
  'use strict';

  const CACHE_PREFIX = 'chmodmap-';
  const CACHE_NAME = CACHE_PREFIX + 'v17';
  const ASSETS = [
    './',
    './index.html',
    './styles.css',
    './src/chmod_engine.js',
    './src/acl_engine.js',
    './src/remediation_engine.js',
    './src/attack_lab_engine.js',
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
          if (key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME) return caches.delete(key);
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

    if (event.request.mode === 'navigate') {
      event.respondWith(
        fetch(event.request).catch(function navigationOffline() {
          return caches.open(CACHE_NAME).then(function openActiveCache(cache) {
            return cache.match('./index.html', { ignoreSearch: true });
          });
        })
      );
      return;
    }

    const networkUpdate = fetch(event.request).then(function updateCache(response) {
      if (!response || !response.ok) return response;
      return caches.open(CACHE_NAME).then(function openActiveCache(cache) {
        return cache.put(event.request, response.clone()).then(function cacheStored() {
          return response;
        });
      });
    });

    event.waitUntil(networkUpdate.catch(function ignoreUpdateFailure() {
      return undefined;
    }));

    event.respondWith(
      caches.open(CACHE_NAME).then(function openActiveCache(cache) {
        return cache.match(event.request, { ignoreSearch: true }).then(function cachedResponse(cached) {
          if (cached) return cached;
          return networkUpdate.catch(function networkFailed() {
            return cached;
          });
        });
      })
    );
  });
})();
