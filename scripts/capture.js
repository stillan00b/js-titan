/* JS Titan in-page capture. Evaluate this in a page (Interceptor `eval --main`,
   or the Claude in Chrome javascript tool). It READS the page:
     - every script URL (tags, preload/modulepreload hints, resource timeline)
     - every inline <script> body, inline event-handler attribute and javascript: URL
     - the rendered HTML and its HTML comments
     - links and forms
     - the bundler's own lazy-chunk table: webpack's chunk-filename function
       (__webpack_require__.u) and public path, Next.js build manifest
   The result is stored as a JSON string in window.__titan and its length is
   returned, so a caller with an output-size limit can read it in slices:
       window.__titan.slice(0, 150000)
   Set window.__titanLite = true first to leave out inline script text and HTML
   (use that when the result must travel through a small tool-output budget). */
(() => {
  const lite = !!window.__titanLite;
  const uniq = (a) => [...new Set(a.filter(Boolean))];
  const docs = [document];
  for (const f of document.querySelectorAll('iframe')) {
    try { if (f.contentDocument && f.contentDocument.documentElement) docs.push(f.contentDocument); } catch (e) { /* cross-origin */ }
  }
  const q = (sel) => docs.flatMap((d) => [...d.querySelectorAll(sel)]);

  // inline event handlers (onclick="...") and javascript: URLs are JavaScript too
  const handlers = [];
  if (!lite) {
    for (const d of docs) {
      const all = d.querySelectorAll('*');
      for (let i = 0; i < all.length && handlers.length < 3000; i++) {
        const el = all[i];
        for (const at of el.attributes) {
          if (/^on[a-z]+$/i.test(at.name) && at.value.trim().length > 3) {
            handlers.push({ tag: el.tagName.toLowerCase(), attr: at.name, id: el.id || '', code: at.value.slice(0, 4000) });
          } else if (/^\s*javascript:/i.test(at.value) && at.value.length > 16) {
            handlers.push({ tag: el.tagName.toLowerCase(), attr: at.name, id: el.id || '', code: at.value.slice(0, 4000) });
          }
        }
      }
    }
  }
  const comments = [];
  if (!lite) {
    for (const d of docs) {
      const w = d.createTreeWalker(d, NodeFilter.SHOW_COMMENT);
      while (w.nextNode() && comments.length < 800) {
        const t = (w.currentNode.nodeValue || '').trim();
        if (t.length > 3) comments.push(t.slice(0, 2000));
      }
    }
  }

  // webpack 5 runtime: borrow __webpack_require__ by registering an empty chunk,
  // then read the chunk-filename function's SOURCE (never called here).
  const webpack = [];
  for (const k of Object.keys(window)) {
    if (!/^webpackChunk|^webpackJsonp|^__LOADABLE_LOADED_CHUNKS__/.test(k) || !Array.isArray(window[k])) continue;
    const info = { global: k, u: null, p: null, miniCss: null, modules: 0, loaded: window[k].length };
    try {
      let req = null;
      window[k].push([[Symbol('jstitan')], {}, (r) => { req = r; }]);
      if (req) {
        info.u = req.u ? String(req.u).slice(0, 400000) : null;
        info.miniCss = req.miniCssF ? String(req.miniCssF).slice(0, 2000) : null;
        info.p = typeof req.p === 'string' ? req.p : null;
        info.modules = req.m ? Object.keys(req.m).length : 0;
      }
    } catch (e) { info.error = String(e).slice(0, 200); }
    webpack.push(info);
  }
  // Next.js publishes route -> chunk lists
  let nextChunks = [];
  try {
    const bm = window.__BUILD_MANIFEST;
    if (bm) {
      const any = q('script[src*="/_next/"]')[0];
      const prefix = any ? any.src.split('/_next/')[0] + '/_next/' : location.origin + '/_next/';
      const walk = (o) => (typeof o === 'string' ? [o] : Array.isArray(o) ? o.flatMap(walk)
        : o && typeof o === 'object' ? Object.values(o).flatMap(walk) : []);
      nextChunks = uniq(walk(bm).filter((s) => /\.m?js$/.test(s)).map((s) => prefix + s.replace(/^\/+/, '')));
      var nextRoutes = Object.keys(bm).filter((x) => x.startsWith('/'));
    }
  } catch (e) { /* ignore */ }

  const html = lite ? '' : (document.documentElement ? document.documentElement.outerHTML : '');
  const d = {
    page: location.href,
    title: document.title,
    scripts: uniq(q('script[src]').map((s) => s.src).concat(
      q('link[rel~="modulepreload"],link[rel~="preload"][as="script"],link[rel~="prefetch"][as="script"]')
        .map((l) => l.href), nextChunks)),
    inline: lite ? [] : q('script:not([src])')
      .map((s) => ({ type: s.type || '', id: s.id || '', text: s.textContent || '' }))
      .filter((x) => x.text.trim().length > 20 && x.text.length < 4000000),
    handlers,
    comments,
    html: html.length < 3500000 ? html : html.slice(0, 3500000),
    resources: performance.getEntriesByType('resource')
      .map((r) => ({ url: r.name, type: r.initiatorType })),
    links: uniq(q('a[href]').map((a) => a.href)).slice(0, 3000),
    forms: docs.flatMap((dd) => [...dd.forms]).map((f) => ({
      action: f.action,
      method: (f.getAttribute('method') || 'GET').toUpperCase(),
      enctype: f.getAttribute('enctype') || '',
      inputs: uniq([...f.elements].map((e) => e.name)),
    })),
    webpack,
    nextRoutes: (typeof nextRoutes !== 'undefined') ? nextRoutes : [],
    frameworks: {
      next: !!window.__NEXT_DATA__ || !!window.next,
      nuxt: !!window.__NUXT__ || !!window.$nuxt,
      react: !!window.React || !!document.querySelector('[data-reactroot],#__next,#root'),
      angular: !!window.ng || !!document.querySelector('[ng-version]'),
      angularjs: !!window.angular,
      vue: !!window.Vue || !!window.__VUE__,
      jquery: (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) || false,
      ngVersion: (document.querySelector('[ng-version]') || { getAttribute() { return null; } }).getAttribute('ng-version'),
      generator: (document.querySelector('meta[name="generator"]') || {}).content || null,
      serviceWorker: !!(navigator.serviceWorker && navigator.serviceWorker.controller),
      csp: (document.querySelector('meta[http-equiv="Content-Security-Policy" i]') || {}).content || null,
    },
  };
  window.__titan = JSON.stringify(d);
  return window.__titan.length;
})()
