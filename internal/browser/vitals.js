// Injected before any page script: records Core Web Vitals entries.
(() => {
  if (window.__vulngo) return;
  const v = (window.__vulngo = { lcp: 0, fcp: 0, cls: 0, longTasks: [] });
  const observe = (type, fn) => {
    try {
      new PerformanceObserver((list) => list.getEntries().forEach(fn)).observe({ type, buffered: true });
    } catch (e) {}
  };
  // LCP and what it was: the element, its resource, how it was loaded.
  const describe = (el) => {
    if (!el || !el.tagName) return '';
    const tag = el.tagName.toLowerCase();
    if (tag === 'img' || tag === 'video') return '<' + tag + ' src="' + (el.currentSrc || el.getAttribute('src') || '').slice(0, 120) + '">';
    const id = el.id ? '#' + el.id : (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/)[0] : '');
    const text = (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 60);
    return tag + id + (text ? ' "' + text + '"' : '');
  };
  observe('largest-contentful-paint', (e) => {
    if (e.startTime < v.lcp) return;
    v.lcp = e.startTime;
    const el = e.element;
    v.lcpEl = describe(el);
    v.lcpUrl = (e.url || '').startsWith('data:') ? '' : (e.url || '').slice(0, 500);
    v.lcpPriority = el && el.getAttribute ? (el.getAttribute('fetchpriority') || '').toLowerCase() : '';
    v.lcpLazy = !!(el && el.getAttribute && (el.getAttribute('loading') || '').toLowerCase() === 'lazy');
  });
  observe('paint', (e) => { if (e.name === 'first-contentful-paint') v.fcp = e.startTime; });
  // CLS: the largest session window (shifts less than 1 s apart, at most 5 s).
  let session = 0, first = 0, last = 0;
  observe('layout-shift', (e) => {
    if (e.hadRecentInput) return;
    if (session && e.startTime - last < 1000 && e.startTime - first < 5000) {
      session += e.value;
    } else {
      session = e.value;
      first = e.startTime;
    }
    last = e.startTime;
    v.cls = Math.max(v.cls, session);
  });
  observe('longtask', (e) => { v.longTasks.push([e.startTime, e.duration]); });
})();
