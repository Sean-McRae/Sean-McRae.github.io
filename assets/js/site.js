// Labyrinth docs: search over /search-index.json, copy buttons on code blocks, mobile menu.
// No dependencies, no network calls beyond this site.
(function () {
  "use strict";

  // ---------- mobile menu ----------
  var menuBtn = document.querySelector(".menu-btn");
  var body = document.body;
  function setMenu(open) {
    body.classList.toggle("nav-open", open);
    if (menuBtn) {
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
      menuBtn.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
    }
  }
  if (menuBtn) {
    menuBtn.addEventListener("click", function () { setMenu(!body.classList.contains("nav-open")); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && body.classList.contains("nav-open")) { setMenu(false); menuBtn.focus(); }
    });
    var sb = document.getElementById("sidebar");
    if (sb) sb.addEventListener("click", function (e) { if (e.target.closest("a")) setMenu(false); });
  }
  var current = document.querySelector('.sidebar a[aria-current="page"]');
  if (current && current.scrollIntoView && window.innerWidth > 1080) {
    var sidebar = document.getElementById("sidebar");
    if (sidebar && current.offsetTop > sidebar.clientHeight - 80) sidebar.scrollTop = current.offsetTop - 120;
  }

  // ---------- copy buttons ----------
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy") ? resolve() : reject(); } catch (err) { reject(err); }
      document.body.removeChild(ta);
    });
  }
  var live = document.createElement("div");
  live.className = "visually-hidden"; live.setAttribute("aria-live", "polite");
  document.body.appendChild(live);
  Array.prototype.forEach.call(document.querySelectorAll("pre > code"), function (code) {
    var btn = document.createElement("button");
    btn.type = "button"; btn.className = "copy-btn"; btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code to clipboard");
    btn.addEventListener("click", function () {
      copyText(code.textContent.replace(/\n$/, "")).then(function () {
        btn.textContent = "Copied"; btn.classList.add("copied"); live.textContent = "Copied to clipboard";
        setTimeout(function () { btn.textContent = "Copy"; btn.classList.remove("copied"); live.textContent = ""; }, 1600);
      }, function () { btn.textContent = "Press Ctrl+C"; });
    });
    code.parentNode.appendChild(btn);
  });

  // ---------- search ----------
  var input = document.getElementById("search-input");
  var list = document.getElementById("search-results");
  if (!input || !list) return;
  var index = null, loading = null, active = -1, results = [];

  function load() {
    if (index) return Promise.resolve(index);
    if (loading) return loading;
    loading = fetch("/search-index.json").then(function (r) { return r.json(); }).then(function (data) {
      index = data.map(function (d) {
        return { d: d, t: d.t.toLowerCase(), s: (d.d || "").toLowerCase(), x: (d.x || "").toLowerCase() };
      });
      return index;
    }).catch(function () { index = []; return index; });
    return loading;
  }

  var KIND_RANK = { Skill: 0, Guide: 1, Plugin: 2, Doctrine: 3, Reference: 4, Index: 5, Home: 6, Page: 7 };
  function search(q) {
    var terms = q.toLowerCase().replace(/^\//, "").split(/\s+/).filter(Boolean);
    if (!terms.length) return [];
    var out = [];
    index.forEach(function (e) {
      var score = 0, all = true;
      var bare = e.t.replace(/^\//, "");
      terms.forEach(function (t) {
        var s = 0;
        if (bare === t) s += 40;
        else if (bare.indexOf(t) === 0) s += 18;
        else if (e.t.indexOf(t) >= 0) s += 10;
        if (e.s.indexOf(t) >= 0) s += 4;
        if (e.x.indexOf(t) >= 0) s += 1;
        if (!s) all = false;
        score += s;
      });
      if (all) out.push({ e: e.d, score: score });
    });
    out.sort(function (a, b) {
      return b.score - a.score || (KIND_RANK[a.e.k] || 9) - (KIND_RANK[b.e.k] || 9) || a.e.t.localeCompare(b.e.t);
    });
    return out.slice(0, 12).map(function (r) { return r.e; });
  }

  function render(q) {
    list.innerHTML = "";
    active = -1;
    if (!q.trim()) { close(); return; }
    results = search(q);
    if (!results.length) {
      var li = document.createElement("li");
      li.className = "empty"; li.setAttribute("role", "option"); li.setAttribute("aria-disabled", "true");
      li.textContent = "No results for “" + q + "”";
      list.appendChild(li);
    }
    results.forEach(function (r, i) {
      var li = document.createElement("li");
      li.setAttribute("role", "option"); li.id = "sr-" + i; li.setAttribute("aria-selected", "false");
      var a = document.createElement("a"); a.href = r.u; a.tabIndex = -1;
      var k = document.createElement("span"); k.className = "kind"; k.textContent = r.k;
      var t = document.createElement("span"); t.className = "title"; t.textContent = r.t;
      var d = document.createElement("span"); d.className = "desc"; d.textContent = r.d || "";
      a.appendChild(k); a.appendChild(t); a.appendChild(d); li.appendChild(a); list.appendChild(li);
    });
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
  }
  function close() {
    list.hidden = true; input.setAttribute("aria-expanded", "false"); input.removeAttribute("aria-activedescendant");
  }
  function highlight(i) {
    var items = list.querySelectorAll('li[role="option"]:not(.empty)');
    if (!items.length) return;
    active = (i + items.length) % items.length;
    Array.prototype.forEach.call(items, function (li, k) { li.setAttribute("aria-selected", k === active ? "true" : "false"); });
    input.setAttribute("aria-activedescendant", items[active].id);
    items[active].scrollIntoView({ block: "nearest" });
  }

  input.addEventListener("focus", function () { load(); });
  input.addEventListener("input", function () { var q = input.value; load().then(function () { if (input.value === q) render(q); }); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "ArrowDown") { e.preventDefault(); highlight(active + 1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); highlight(active - 1); }
    else if (e.key === "Enter") {
      e.preventDefault();
      var r = results[active >= 0 ? active : 0];
      if (r) window.location.href = r.u;
    } else if (e.key === "Escape") { input.value = ""; close(); input.blur(); }
  });
  document.addEventListener("click", function (e) { if (!e.target.closest(".search")) close(); });
  document.addEventListener("keydown", function (e) {
    var tag = (document.activeElement && document.activeElement.tagName) || "";
    if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(tag)) {
      e.preventDefault(); input.focus();
    }
  });
})();
