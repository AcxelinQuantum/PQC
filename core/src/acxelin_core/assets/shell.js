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
/* Settings > Theme: Automatic follows the system; Light or Dark is kept in this browser (a display choice, never a secret). */
const acxTheme = {
  get() { try { return localStorage.getItem("acx-theme") || "auto"; } catch (e) { return "auto"; } },
  apply(t) { if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme; },
  set(t) { try { if (t === "auto") localStorage.removeItem("acx-theme"); else localStorage.setItem("acx-theme", t); } catch (e) {} acxTheme.apply(t); },
  control() {
    const box = document.createElement("fieldset"), legend = document.createElement("legend"), row = document.createElement("div");
    box.className = "theme-choice"; legend.textContent = "Theme"; row.className = "choices";
    for (const [value, label, hint] of [["auto", "Automatic", "follow this computer's setting"], ["light", "Light", ""], ["dark", "Dark", ""]]) {
      const l = document.createElement("label"), r = document.createElement("input"), t = document.createElement("span");
      r.type = "radio"; r.name = "acx-theme"; r.value = value; r.checked = acxTheme.get() === value; r.onchange = () => acxTheme.set(value);
      t.textContent = hint ? label + " (" + hint + ")" : label;
      l.append(r, t); row.append(l);
    }
    box.append(legend, row);
    return box;
  },
};
acxTheme.apply(acxTheme.get());
/* Motion (shell.css explains it): acxMotion.pulse(el) confirms what just succeeded, acxMotion.swap(button, label) crossfades a
   control's label through a blur, and new results, alerts and tab panels are revealed through a mask. With reduced motion
   the label simply changes. */
const acxMotion = {
  still: () => matchMedia("(prefers-reduced-motion: reduce)").matches,
  pulse(el) { if (!el || acxMotion.still()) return; el.classList.remove("acx-pulse"); void el.offsetWidth; el.classList.add("acx-pulse"); el.addEventListener("animationend", () => el.classList.remove("acx-pulse"), {once: true}); },
  swap(el, label) {
    if (acxMotion.still() || !el.animate) { el.textContent = label; return; }
    el.animate([{opacity: 1, filter: "blur(0)"}, {opacity: 0, filter: "blur(4px)"}], {duration: 110, easing: "ease-in"}).onfinish = () => {
      el.textContent = label;
      el.animate([{opacity: 0, filter: "blur(4px)"}, {opacity: 1, filter: "blur(0)"}], {duration: 160, easing: "ease-out"});
    };
  },
  reveal(el) {
    if (acxMotion.still() || !el.animate) return;
    const mask = "linear-gradient(to bottom,#000 40%,transparent 60%)";
    el.animate([{maskImage: mask, webkitMaskImage: mask, maskSize: "100% 260%", webkitMaskSize: "100% 260%", maskPosition: "0 100%", webkitMaskPosition: "0 100%"},
      {maskImage: mask, webkitMaskImage: mask, maskSize: "100% 260%", webkitMaskSize: "100% 260%", maskPosition: "0 0", webkitMaskPosition: "0 0"}], {duration: 320, easing: "cubic-bezier(.2,.7,.3,1)"});
  },
  /* Rubber band: a horizontal strip (tabs, a wide table) gives a little past its end and springs back. */
  band(strip, dx) {
    if (acxMotion.still() || strip.dataset.band) return;
    const max = strip.scrollWidth - strip.clientWidth, x = strip.scrollLeft;
    if (max <= 0 || !((dx < 0 && x <= 0) || (dx > 0 && x >= max - 1))) return;
    strip.dataset.band = "1";
    const d = Math.max(-14, Math.min(14, -dx * .25));
    const a = [...strip.children].map((c) => c.animate([{transform: "none"}, {transform: `translateX(${d}px)`}, {transform: "none"}], {duration: 380, easing: "cubic-bezier(.3,1.6,.5,1)"}));
    Promise.all(a.map((x) => x.finished)).finally(() => delete strip.dataset.band);
  },
};
document.addEventListener("wheel", (e) => {
  const strip = e.target.closest && e.target.closest(".tabs,.scroll");
  const dx = e.deltaX || (e.shiftKey ? e.deltaY : 0);
  if (strip && dx) acxMotion.band(strip, dx);
}, {passive: true});
new MutationObserver((changes) => {
  for (const c of changes) {
    const t = c.type === "characterData" ? c.target.parentElement : c.target;
    if (c.type !== "childList" && !t) continue;
    if (t && t.matches && t.matches(".msg,[role=alert]") && t.textContent) { acxMotion.reveal(t); continue; }
    for (const n of c.addedNodes) {
      if (n.nodeType !== 1 || !(n.matches(".result,.verdict,.ok-msg") || (t && t.matches && t.matches("[role=tabpanel]")))) continue;
      acxMotion.reveal(n);
      if (n.matches(".result") && n.querySelector(".ok-msg,.verdict.ok")) acxMotion.pulse(n);
    }
  }
}).observe(document.body, {childList: true, subtree: true, characterData: true});
