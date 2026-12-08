(function () {
  var root = document.documentElement, toggle = document.getElementById('theme-toggle');
  function apply(theme) {
    root.dataset.theme = theme;
    if (toggle) { toggle.textContent = theme === 'dark' ? '☀ Giao diện sáng' : '☾ Giao diện tối'; toggle.setAttribute('aria-pressed', String(theme === 'dark')); }
  }
  var theme = 'light';
  try { theme = localStorage.getItem('soc-theme') === 'dark' ? 'dark' : 'light'; } catch (e) {}
  apply(theme);
  if (toggle) {
    toggle.onclick = function () {
      var next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      apply(next);
      try { localStorage.setItem('soc-theme', next); } catch (e) {}
    };
  }
  var current = document.body.getAttribute('data-version');
  var badge = document.getElementById('live');
  function check() {
    fetch('/api/soc-assessment/version', {cache: 'no-store'})
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (current && d.version && d.version !== current) { window.location.reload(); return; }
        if (badge) { badge.textContent = '● Cập nhật lúc ' + new Date().toLocaleTimeString('vi-VN'); }
      })
      .catch(function () { if (badge) { badge.textContent = '○ Mất kết nối, đang thử lại'; } });
  }
  setInterval(check, 10000);
})();
