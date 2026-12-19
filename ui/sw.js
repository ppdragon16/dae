// SPDX-License-Identifier: AGPL-3.0-only
//
// Service worker: 让面板可以被"安装"(Chrome 地址栏的 Install app 要求 manifest +
// 一个带 fetch 处理的 service worker)。它只做两件事:
//
//   1. 缓存 /ui/ 下的静态外壳 (HTML/脚本/图标), 断网时还能打开页面看到错误提示;
//   2. 其它请求一律走网络 —— 网络优先, 成功才写缓存。
//
// /api/ 永远不经过缓存: 这是控制面板, 拿到旧数据比拿不到更糟。

const CACHE = 'dae-ui-v3';
const SHELL = [
  './',
  './favicon.svg',
  './favicon-maskable.svg',
  './manifest.webmanifest',
  './theme.js',
  './i18n.js',
  './api.js',
  './nav.js',
  './chart.js',
  './explain.js',
  './cards.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      // 单个资源 404 不该让整个安装失败 (面板的页面文件版本可能对不上)
      .then((cache) => Promise.allSettled(SHELL.map((url) => cache.add(url))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;   // 控制接口永远走网络
  const scope = self.registration.scope;          // .../ui/
  if (!url.pathname.startsWith(new URL(scope).pathname)) return;

  event.respondWith(networkFirst(req));
});

async function networkFirst(req) {
  const cache = await caches.open(CACHE);
  try {
    const resp = await fetch(req);
    if (resp && resp.ok) cache.put(req, resp.clone());
    return resp;
  } catch (err) {
    const hit = await cache.match(req, { ignoreSearch: true });
    if (hit) return hit;
    throw err;
  }
}
