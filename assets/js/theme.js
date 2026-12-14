// Light/dark toggle. The page's <head> sets data-theme before first paint (saved choice,
// else the system preference); this only flips and saves it.
(function () {
  var root = document.documentElement;
  var toggle = document.getElementById("theme-toggle");
  if (!toggle) return;
  function current() {
    return root.getAttribute("data-theme") === "light" ? "light" : "dark";
  }
  function label() {
    toggle.setAttribute("aria-label", current() === "light" ? "Switch to dark mode" : "Switch to light mode");
  }
  label();
  toggle.addEventListener("click", function () {
    var next = current() === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch (e) {}
    label();
  });
  var yearEl = document.getElementById("year");
  if (yearEl) yearEl.textContent = new Date().getFullYear();
})();
