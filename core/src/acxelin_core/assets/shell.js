/* Shared by every console page: `backticks` in a message show as code, and table cells carry their column name for the stacked phone layout. */
const acxText = (s) => String(s ?? "").split("`").map((part, i) => { if (i % 2 === 0) return document.createTextNode(part); const c = document.createElement("code"); c.textContent = part; return c; });
new MutationObserver(() => {
  for (const t of document.querySelectorAll(".scroll table")) {
    const heads = [...(t.tHead ? t.tHead.rows[0].cells : [])].map((c) => c.textContent);
    for (const r of t.tBodies[0] ? t.tBodies[0].rows : []) [...r.cells].forEach((c, i) => { if (heads[i] && c.dataset.label !== heads[i]) c.dataset.label = heads[i]; });
  }
}).observe(document.body, {childList: true, subtree: true});
/* The guided first run (acxelin_core/firstrun.py): acxFirstRun.steps(run) draws the numbered steps, done ones ticked and the
   current one marked; the product draws the step's own work below it. Settings calls acxFirstRun.reopen(). */
const acxFirstRun = {
  get: () => acx.api("first-run"),
  done: (step) => acx.api("first-run", {action: "done", step}),
  close: () => acx.api("first-run", {action: "close"}),
  reopen: () => acx.api("first-run", {action: "reopen"}),
  steps(run) {
    const ol = document.createElement("ol");
    ol.className = "steps"; ol.setAttribute("aria-label", "Getting started");
    for (const s of run.steps) {
      const li = document.createElement("li");
      li.textContent = s.title;
      if (s.done) { li.className = "done"; const sr = document.createElement("span"); sr.className = "sr"; sr.textContent = " (done)"; li.append(sr); }
      else if (s.id === run.current) { li.className = "now"; li.setAttribute("aria-current", "step"); }
      ol.append(li);
    }
    return ol;
  },
};
