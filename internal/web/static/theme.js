// Theme switch, delete confirmation, collapsed groups and missing icons. Loaded in <head> without defer, so a saved theme applies before the first paint.
(() => {
  const root = document.documentElement;
  root.dataset.js = "";
  // Storage can be blocked; the switch then lasts until the next page load.
  try {
    const saved = localStorage.getItem("theme");
    if (saved === "light" || saved === "dark") root.dataset.theme = saved;
  } catch {}
  document.addEventListener("click", (event) => {
    if (!event.target.closest(".theme")) return;
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("theme", root.dataset.theme); } catch {}
  });

  document.addEventListener("submit", (event) => {
    const question = event.target.dataset.confirm;
    if (question && !confirm(question)) event.preventDefault();
  });

  // A tool without an icon keeps the letter under the image. Errors do not bubble, so capture them.
  document.addEventListener("error", (event) => {
    if (event.target.matches?.(".icon img, summary img")) event.target.remove();
  }, true);
  document.addEventListener("load", (event) => {
    if (event.target.matches?.(".icon img")) event.target.classList.add("loaded");
  }, true);

  const collapsed = new Set();
  try {
    for (const name of JSON.parse(localStorage.getItem("collapsed")) || []) collapsed.add(name);
  } catch {}
  // A search opens every group, so that no match stays hidden.
  const restore = () => {
    const searching = document.querySelector("#q")?.value.trim();
    for (const group of document.querySelectorAll("details.group")) {
      group.open = !!searching || !collapsed.has(group.dataset.group);
    }
  };
  document.addEventListener("DOMContentLoaded", restore);
  document.addEventListener("htmx:afterSettle", restore);
  document.addEventListener("click", (event) => {
    const group = event.target.closest("summary")?.parentElement;
    if (!group?.matches("details.group")) return;
    // The click has not toggled the group yet: an open one is closing.
    if (group.open) collapsed.add(group.dataset.group);
    else collapsed.delete(group.dataset.group);
    try { localStorage.setItem("collapsed", JSON.stringify([...collapsed])); } catch {}
  });
})();
