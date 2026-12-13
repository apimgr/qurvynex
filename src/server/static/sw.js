"use strict";

const CACHE_NAME = "shortner-cache-v__BUILD_STAMP__";
const CACHE_PREFIX = "shortner-cache-v";
const GENERATED_CSS = /\/static\/css\/(runtime|swagger-theme|graphql-theme)\.css$/;
const SCOPE_PATH = new URL(self.registration.scope).pathname;
const PRECACHE = [
  "/static/css/common.css?v=__BUILD_STAMP__",
  "/static/css/components.css?v=__BUILD_STAMP__",
  "/static/css/public.css?v=__BUILD_STAMP__",
  "/static/js/app.js?v=__BUILD_STAMP__",
  "/static/favicon.ico?v=__BUILD_STAMP__",
  "/static/images/shortner-og.png?v=__BUILD_STAMP__",
  "/static/splash/iphone-1179x2556.png?v=__BUILD_STAMP__",
  "/static/splash/iphone-1284x2778.png?v=__BUILD_STAMP__",
  "/static/icons/icon-72.png?v=__BUILD_STAMP__",
  "/static/icons/icon-96.png?v=__BUILD_STAMP__",
  "/static/icons/icon-128.png?v=__BUILD_STAMP__",
  "/static/icons/icon-144.png?v=__BUILD_STAMP__",
  "/static/icons/icon-152.png?v=__BUILD_STAMP__",
  "/static/icons/icon-180.png?v=__BUILD_STAMP__",
  "/static/icons/icon-192.png?v=__BUILD_STAMP__",
  "/static/icons/icon-384.png?v=__BUILD_STAMP__",
  "/static/icons/icon-512.png?v=__BUILD_STAMP__",
  "/static/icons/icon-maskable-192.png?v=__BUILD_STAMP__",
  "/static/icons/icon-maskable-512.png?v=__BUILD_STAMP__"
];

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then(async (cache) => {
    await Promise.all(PRECACHE.map(async (url) => {
      const response = await fetch(url, { cache: "reload" });
      if (!response.ok || response.redirected) throw new Error("refusing to precache a failed or redirected response");
      await cache.put(url, response);
    }));
    if (!self.registration.active) await self.skipWaiting();
  }));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME).map((key) => caches.delete(key)))).then(() => self.clients.claim()));
});

const NAV_TIMEOUT_MS = 8000;
const OFFLINE_PREFIX = new URL(self.registration.scope).pathname + "__offline/";
const VARIANT_KEY = OFFLINE_PREFIX + "current-variant";
const validVariant = (value) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);

function offlineKey(variant, url) {
  return new Request(new URL(OFFLINE_PREFIX + variant + url.pathname + url.search, self.location.origin));
}

async function currentVariant(cache) {
  const stored = await cache.match(VARIANT_KEY);
  return stored ? stored.text() : "";
}

async function deletePageVariants(cache, request) {
  const wanted = new URL(request.url);
  const keys = await cache.keys();
  await Promise.all(keys.filter((key) => {
    const path = new URL(key.url).pathname;
    if (!path.startsWith(OFFLINE_PREFIX)) return false;
    const rest = path.slice(OFFLINE_PREFIX.length);
    const slash = rest.indexOf("/");
    return slash > 0 && rest.slice(slash) + new URL(key.url).search === wanted.pathname + wanted.search;
  }).map((key) => cache.delete(key)));
}

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type === "OFFLINE_VARIANT" && validVariant(data.variant || "")) {
    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(VARIANT_KEY, new Response(data.variant))));
  }
});

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("network timeout")), ms);
    promise.then((value) => {
      clearTimeout(timer);
      resolve(value);
    }, (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

// A failed navigation is retried once within the original network budget.
async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  const scopedPath = url.pathname.startsWith(SCOPE_PATH)
    ? "/" + url.pathname.slice(SCOPE_PATH.length)
    : url.pathname;
  if (request.method !== "GET" || url.origin !== self.location.origin || scopedPath.startsWith("/api/")) return;

  if (request.mode === "navigate") {
    event.respondWith(fetchNavigation(request).then(async (response) => {
      if (response.redirected) {
        event.waitUntil(caches.open(CACHE_NAME).then((cache) => deletePageVariants(cache, request)).catch(() => false));
        return response;
      }
      const variant = response.headers.get("X-Offline-Variant") || "";
      if (response.ok && response.headers.get("X-Offline-Cache") === "public" && validVariant(variant)) {
        event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(offlineKey(variant, url), response.clone())).catch(() => false));
      } else {
        event.waitUntil(caches.open(CACHE_NAME).then((cache) => deletePageVariants(cache, request)).catch(() => false));
      }
      return response;
    }).catch(async () => {
      const cache = await caches.open(CACHE_NAME);
      const variant = await currentVariant(cache);
      return (variant && await cache.match(offlineKey(variant, url))) || offlineFallbackResponse();
    }).catch(() => offlineFallbackResponse()));
    return;
  }

  if (GENERATED_CSS.test(scopedPath)) {
    event.respondWith(fetch(request).then(async (response) => {
      if (!response.ok || response.redirected) return response;
      event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(request, response.clone())).catch(() => false));
      return response;
    }).catch(async () => {
      const cached = await cachedResponse(request);
      return cached || new Response("", { status: 504, statusText: "Gateway Timeout" });
    }));
    return;
  }

  if (scopedPath.startsWith("/static/")) {
    event.respondWith(cachedResponse(request).then((cached) => cached || fetch(request).then((response) => {
      if (!response.ok || response.redirected) throw new Error("refusing to cache a failed or redirected asset");
      event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(request, response.clone())).catch(() => false));
      return response;
    })).catch(() => new Response("", { status: 504, statusText: "Gateway Timeout" })));
  }
});

async function cachedResponse(request) {
  const response = await (await caches.open(CACHE_NAME)).match(request);
  return response && response.ok && !response.redirected ? response : null;
}

const STRINGS_CACHE = "shortner-offline-strings";
const DEFAULT_STRINGS = {
  lang: "en",
  dir: "ltr",
  title: "Offline",
  heading: "You are offline",
  message: "This page could not be loaded and no cached copy is available. Check your connection and try again.",
  reload: "Reload"
};

function escapeHtml(value) {
  return String(value).replace(/[&<>\"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" })[character]);
}

async function offlineFallbackResponse() {
  let strings = DEFAULT_STRINGS;
  try {
    const stored = await (await caches.open(STRINGS_CACHE)).match("/offline-strings.json");
    if (stored) strings = Object.assign({}, DEFAULT_STRINGS, await stored.json());
  } catch (_) {
    strings = DEFAULT_STRINGS;
  }
  return new Response("<!doctype html><html lang=\"" + escapeHtml(strings.lang) + "\" dir=\"" + escapeHtml(strings.dir) + "\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + escapeHtml(strings.title) + "</title></head><body><main><h1>" + escapeHtml(strings.heading) + "</h1><p>" + escapeHtml(strings.message) + "</p><a href=\"./\">" + escapeHtml(strings.reload) + "</a></main></body></html>", {
    status: 503,
    statusText: "Service Unavailable",
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}
