"use strict";
// The film stage: every layer is a pure function of time, so a frame can be rendered at any t, in any order, and the
// same t always gives the same picture. render.py calls load(spec) once and then seek(t) for each frame.
const FRAME = document.getElementById("frame");
const W = 1920, H = 1080, BAR = 40;

function bezier(x1, y1, x2, y2) {
  const cx = 3 * x1, bx = 3 * (x2 - x1) - cx, ax = 1 - cx - bx, cy = 3 * y1, by = 3 * (y2 - y1) - cy, ay = 1 - cy - by;
  return (t) => {
    if (t <= 0) return 0;
    if (t >= 1) return 1;
    let u = t;
    for (let i = 0; i < 10; i++) {
      const x = ((ax * u + bx) * u + cx) * u - t, d = (3 * ax * u + 2 * bx) * u + cx;
      if (Math.abs(x) < 1e-6 || Math.abs(d) < 1e-6) break;
      u = Math.min(1, Math.max(0, u - x / d));
    }
    return ((ay * u + by) * u + cy) * u;
  };
}
const OUT = bezier(0.2, 0, 0, 1), INOUT = bezier(0.45, 0, 0.2, 1);
const ramp = (t, a, d, e = OUT) => (d <= 0 ? (t >= a ? 1 : 0) : e(Math.min(1, Math.max(0, (t - a) / d))));
const lerp = (a, b, k) => a + (b - a) * k;
const r2 = (v) => Math.round(v * 100) / 100;
let SIG = [], PENDING = [];

function set(el, prop, value) {
  value = String(value);
  if (el.style[prop] !== value) el.style[prop] = value;
  SIG.push(value);
}
function h(tag, cls, html) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html != null) e.innerHTML = html;
  return e;
}
let LOGOS = 0;
const logo = () => { const k = ++LOGOS; return (window.SPEC.logo || "").replace(/(["(#])logo-([a-z])/g, `$1logo${k}-$2`); };
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
// `code` in the script's text becomes monospaced type
const rich = (s) => esc(s).replace(/`([^`]+)`/g, '<span style="font-family:var(--mono);font-size:.9em">$1</span>');

function fades(spec, el, t, fin = 0.35, fout = 0.35) {
  const k = Math.min(spec.fadeIn === 0 ? 1 : ramp(t, spec.start, spec.fadeIn ?? fin), spec.fadeOut === 0 ? 1 : 1 - ramp(t, spec.end - (spec.fadeOut ?? fout), spec.fadeOut ?? fout, INOUT));
  set(el, "opacity", r2(k));
}
function rise(el, k, px = 16) {
  set(el, "opacity", r2(k));
  set(el, "transform", `translateY(${r2((1 - k) * px)}px)`);
}

// A camera: keys are states {t, s, fx, fy, dur}; the move into a key happens over `dur` seconds ending at its t.
function camera(keys, local) {
  if (!keys || !keys.length) return {s: 1, fx: W / 2, fy: H / 2};
  let cur = keys[0];
  for (let i = 1; i < keys.length; i++) {
    const k = keys[i], dur = k.dur ?? 1.5;
    if (local >= k.t) { cur = k; continue; }
    const m = ramp(local, k.t - dur, dur, INOUT);
    return {s: lerp(cur.s, k.s, m), fx: lerp(cur.fx, k.fx, m), fy: lerp(cur.fy, k.fy, m)};
  }
  return cur;
}
function camTransform(el, s, px, py) {
  const k = Math.min(1, Math.max(0, (s - 1) / 0.4));
  const cx = px + (W / 2 - px) * k, cy = py + (H / 2 - py) * k;
  set(el, "transform", `translate(${r2(cx - s * px)}px, ${r2(cy - s * py)}px) scale(${r2(s * 1000) / 1000})`);
}

function storyChrome(el, spec) {
  el.append(h("div", "story-vignette"), h("div", "story-glow"));
  if (spec.letterbox !== false) el.append(h("div", "story-bar top"), h("div", "story-bar bot"));
  const copy = h("div", "story-copy");
  let eyebrow = null, sub = null, pill = null;
  const words = [];
  if (spec.eyebrow) { eyebrow = h("div", "story-eyebrow", esc(spec.eyebrow)); copy.appendChild(eyebrow); }
  if (spec.headline) {
    const hd = h("div", "story-head"), hAt = spec.headlineAt ?? 0.65;
    spec.headline.split(" ").forEach((w, j) => {
      const span = h("span", "w", rich(w));
      if (spec.rule === j) { const r = h("span", "rule"); span.appendChild(r); words.push({el: r, rule: true, at: spec.ruleAt ?? hAt + 1.0}); }
      hd.append(span, " ");
      words.push({el: span, at: hAt + j * (spec.stagger ?? 0.08)});
    });
    copy.appendChild(hd);
  }
  if (spec.sub) { sub = h("div", "story-sub", rich(spec.sub)); copy.appendChild(sub); }
  if (spec.eyebrow || spec.headline || spec.sub) el.appendChild(copy);
  if (spec.pill) { pill = h("div", "story-pill", rich(spec.pill)); el.appendChild(pill); }
  return {update(local) {
    if (eyebrow) rise(eyebrow, ramp(local, spec.eyebrowAt ?? 0.35, 0.55), 12);
    for (const w of words) {
      if (w.rule) { set(w.el, "transform", `scaleX(${r2(ramp(local, w.at, 0.75, INOUT))})`); continue; }
      rise(w.el, ramp(local, w.at, 0.45), 14);
    }
    if (sub) rise(sub, ramp(local, spec.subAt ?? 1.35, 0.6), 14);
    if (pill) rise(pill, ramp(local, spec.pillAt ?? 1.1, 0.6), 12);
  }};
}

let CID = 0;
function cinemaBackdrop(kind) {
  const ns = "http://www.w3.org/2000/svg", id = `c${++CID}`;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "cinema-svg");
  svg.setAttribute("viewBox", "0 0 1920 1080");
  const defs = `<defs>
    <radialGradient id="${id}sky" cx="72%" cy="26%" r="82%"><stop offset="0%" stop-color="#21384d"/><stop offset="48%" stop-color="#101c28"/><stop offset="100%" stop-color="#060c12"/></radialGradient>
    <radialGradient id="${id}amb" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#ffbf00" stop-opacity=".46"/><stop offset="50%" stop-color="#ffbf00" stop-opacity=".12"/><stop offset="100%" stop-color="#ffbf00" stop-opacity="0"/></radialGradient>
    <radialGradient id="${id}ok" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#5fd197" stop-opacity=".36"/><stop offset="60%" stop-color="#5fd197" stop-opacity=".07"/><stop offset="100%" stop-color="#5fd197" stop-opacity="0"/></radialGradient>
    <linearGradient id="${id}glass" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#335069" stop-opacity=".42"/><stop offset="100%" stop-color="#0a131c" stop-opacity=".08"/></linearGradient>
    <linearGradient id="${id}beam" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#ffbf00" stop-opacity="0"/><stop offset="50%" stop-color="#ffbf00" stop-opacity=".75"/><stop offset="100%" stop-color="#ffbf00" stop-opacity="0"/></linearGradient>
    <linearGradient id="${id}shaft" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#ffbf00" stop-opacity=".24"/><stop offset="70%" stop-color="#ffbf00" stop-opacity=".04"/><stop offset="100%" stop-color="#ffbf00" stop-opacity="0"/></linearGradient>
    <linearGradient id="${id}floor" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#152636" stop-opacity=".65"/><stop offset="100%" stop-color="#050a0f" stop-opacity=".95"/></linearGradient>
  </defs>`;
  // Subtle drifting cinematic light motes shared across worlds
  const motes = Array.from({length: 16}, (_, i) => {
    const x = 180 + ((i * 197) % 1620), y = 140 + ((i * 131) % 720), r = 2 + (i % 4) * 1.4;
    return `<circle class="mote" data-i="${i}" cx="${x}" cy="${y}" r="${r}" fill="${i % 3 ? "#ffbf00" : "#8ec5e8"}" opacity=".28"/>`;
  }).join("");
  let body = `<rect width="1920" height="1080" fill="url(#${id}sky)"/>`;
  let sceneAnim = () => {};

  if (kind === "boardroom") {
    const towers = [[920,330,115,520],[1055,235,145,615],[1220,355,110,495],[1350,185,175,665],[1545,275,130,575],[1695,220,155,630]];
    const wins = towers.map(([x,y,w,h]) => {
      let s = `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="#09121a" stroke="#1f3447" stroke-width="1.5"/>`;
      for (let r = y + 24; r < y + h - 70; r += 32) {
        for (let c = x + 16; c < x + w - 20; c += 26) {
          const lit = ((x + r * 3 + c) % 7) === 0;
          s += `<rect x="${c}" y="${r}" width="13" height="9" rx="1" fill="${lit ? "#ffbf00" : "#284359"}" opacity="${lit ? ".72" : ".26"}"/>`;
        }
      }
      return s;
    }).join("");
    const mullions = [220,560,900,1240,1580,1880].map((x) => `<line x1="${x}" y1="0" x2="${x}" y2="1080" stroke="#070e15" stroke-width="12" opacity=".82"/>`).join("");
    const nodes = [[1030,295],[1180,415],[1330,315],[1490,455],[1650,340],[1430,235]].map(([x,y],i) =>
      `<g class="cn" data-i="${i}"><circle cx="${x}" cy="${y}" r="34" fill="url(#${id}amb)"/><circle cx="${x}" cy="${y}" r="14" fill="none" stroke="#ffbf00" stroke-width="1.5" opacity=".55"/><circle cx="${x}" cy="${y}" r="5" fill="#ffbf00"/></g>`).join("");
    body += `<g class="far-p"><circle cx="1480" cy="280" r="520" fill="url(#${id}amb)" opacity=".65"/>${wins}</g>
      <g class="mid-p"><polygon points="880,0 1320,0 1020,1080 560,1080" fill="url(#${id}shaft)" opacity=".55"/>${nodes}</g>
      <g class="near-p">${mullions}<polygon points="0,815 1920,760 1920,1080 0,1080" fill="url(#${id}floor)"/>
      <line x1="0" y1="815" x2="1920" y2="760" stroke="#ffbf00" stroke-width="2.5" opacity=".45"/></g>
      <rect class="sweep" x="-420" y="0" width="420" height="1080" fill="url(#${id}beam)" opacity=".08"/>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".far-p"), "transform", `translate(${r2(-14 * e)}px, ${r2(-4 * e)}px)`);
      set(svg.querySelector(".mid-p"), "transform", `translate(${r2(-28 * e)}px, ${r2(-8 * e)}px)`);
      set(svg.querySelector(".near-p"), "transform", `translate(${r2(-46 * e)}px, 0px)`);
      set(svg.querySelector(".sweep"), "transform", `translate(${r2(p * 2500)}px, 0px)`);
      svg.querySelectorAll(".cn").forEach((g) => {
        const i = Number(g.dataset.i);
        set(g, "opacity", r2(0.4 + 0.6 * (0.5 + 0.5 * Math.sin(t * 2.2 + i * 1.1))));
      });
    };
  } else if (kind === "datacenter") {
    // Dramatic one-point perspective server hall with breathing amber rack LEDs and flowing floor traces
    const vx = 1280, vy = 470;
    let racks = "";
    for (let i = 0; i < 6; i++) {
      const k = Math.pow(0.76, i), k2 = Math.pow(0.76, i + 0.82);
      const lx1 = vx - 880 * k, lx2 = vx - 880 * k2, rx1 = vx + 580 * k, rx2 = vx + 580 * k2;
      const yt1 = vy - 440 * k, yb1 = vy + 460 * k, yt2 = vy - 440 * k2, yb2 = vy + 460 * k2;
      racks += `<polygon points="${lx1},${yt1} ${lx2},${yt2} ${lx2},${yb2} ${lx1},${yb1}" fill="#0a131c" stroke="#223a50" stroke-width="2"/>`;
      racks += `<polygon points="${rx1},${yt1} ${rx2},${yt2} ${rx2},${yb2} ${rx1},${yb1}" fill="#0a131c" stroke="#223a50" stroke-width="2"/>`;
      for (let u = 0; u < 7; u++) {
        const frac = 0.14 + u * 0.11;
        const yl1 = yt1 + (yb1 - yt1) * frac, yl2 = yt2 + (yb2 - yt2) * frac;
        const lit = (i + u) % 3 === 0;
        racks += `<line class="led" data-i="${i * 7 + u}" x1="${lx1 + (lx2 - lx1) * 0.18}" y1="${yl1}" x2="${lx1 + (lx2 - lx1) * 0.82}" y2="${yl2}" stroke="${lit ? "#ffbf00" : "#5fd197"}" stroke-width="${r2(3.2 * k)}" opacity="${lit ? ".85" : ".45"}"/>`;
        racks += `<line class="led" data-i="${i * 7 + u + 3}" x1="${rx1 + (rx2 - rx1) * 0.18}" y1="${yl1}" x2="${rx1 + (rx2 - rx1) * 0.82}" y2="${yl2}" stroke="${lit ? "#ffbf00" : "#3a6585"}" stroke-width="${r2(3.2 * k)}" opacity=".75"/>`;
      }
    }
    const beams = [-480,-260,-80,90,260].map((dx,i) => `<line class="fl" data-i="${i}" x1="${vx}" y1="${vy}" x2="${vx + dx * 2.2}" y2="1080" stroke="${i===2?"#ffbf00":"#2c4a63"}" stroke-width="${i===2?3:1.8}" stroke-dasharray="26 24" opacity="${i===2?.75:.45}"/>`).join("");
    body += `<circle cx="${vx}" cy="${vy}" r="420" fill="url(#${id}amb)" opacity=".75"/>
      <polygon points="0,1080 ${vx},${vy} 1920,1080" fill="url(#${id}floor)"/>
      <g class="cam-d" transform-origin="${vx} ${vy}">${beams}${racks}
      <circle cx="${vx}" cy="${vy}" r="54" fill="url(#${id}amb)"/><circle cx="${vx}" cy="${vy}" r="9" fill="#ffbf00"/></g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".cam-d"), "transform", `scale(${r2(1 + 0.08 * e)})`);
      svg.querySelectorAll(".fl").forEach((ln) => set(ln, "strokeDashoffset", r2(-t * 95)));
      svg.querySelectorAll(".led").forEach((ln) => {
        const i = Number(ln.dataset.i);
        set(ln, "opacity", r2(0.35 + 0.65 * (0.5 + 0.5 * Math.sin(t * 2.6 + i * 0.9))));
      });
    };
  } else if (kind === "desk") {
    // Stylized twilight platform studio: warm amber desk lamp cone, angled dark monitors, evening window
    const codeLines = [0,1,2,3,4,5,6].map((i) => `<rect class="cl" data-i="${i}" x="1035" y="${350 + i * 26}" width="${90 + ((i * 53) % 140)}" height="8" rx="4" fill="${i === 2 ? "#ff8c74" : (i === 5 ? "#ffbf00" : "#3a5c78")}" opacity=".85"/>`).join("");
    const codeLines2 = [0,1,2,3,4,5].map((i) => `<rect class="cl" data-i="${i+7}" x="1370" y="${375 + i * 26}" width="${80 + ((i * 61) % 130)}" height="8" rx="4" fill="${i === 1 ? "#5fd197" : "#34546e"}" opacity=".8"/>`).join("");
    body += `<g class="far-p">
        <rect x="880" y="90" width="920" height="580" rx="8" fill="#0b151f" stroke="#22384c" stroke-width="3"/>
        <line x1="1340" y1="90" x2="1340" y2="670" stroke="#182b3b" stroke-width="6"/>
        <circle cx="1580" cy="240" r="240" fill="url(#${id}amb)" opacity=".32"/>
      </g>
      <g class="mid-p">
        <polygon points="1620,250 1830,780 1240,780" fill="url(#${id}shaft)" opacity=".8"/>
        <path d="M 1645 220 L 1605 265 L 1685 265 Z" fill="#182a3a" stroke="#ffbf00" stroke-width="2.5"/>
        <line x1="1645" y1="220" x2="1720" y2="140" stroke="#2d485f" stroke-width="6" stroke-linecap="round"/>
        <rect x="1000" y="315" width="310" height="230" rx="12" fill="#0b141d" stroke="#ffbf00" stroke-width="2.5"/>
        <rect x="1335" y="340" width="290" height="205" rx="12" fill="#0b141d" stroke="#2c4860" stroke-width="2"/>
        ${codeLines}${codeLines2}
        <rect x="1135" y="545" width="40" height="65" fill="#182a3a"/><rect x="1095" y="608" width="120" height="10" rx="5" fill="#294359"/>
        <rect x="1460" y="545" width="36" height="65" fill="#182a3a"/><rect x="1425" y="608" width="106" height="10" rx="5" fill="#294359"/>
      </g>
      <g class="near-p">
        <polygon points="0,635 1920,605 1920,1080 0,1080" fill="url(#${id}floor)"/>
        <line x1="0" y1="635" x2="1920" y2="605" stroke="#ffbf00" stroke-width="2.5" opacity=".48"/>
      </g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".far-p"), "transform", `translate(${r2(-12 * e)}px, 0px)`);
      set(svg.querySelector(".mid-p"), "transform", `translate(${r2(-26 * e)}px, ${r2(-6 * e)}px)`);
      set(svg.querySelector(".near-p"), "transform", `translate(${r2(-40 * e)}px, 0px)`);
      svg.querySelectorAll(".cl").forEach((r) => {
        const i = Number(r.dataset.i);
        set(r, "opacity", r2(0.45 + 0.5 * (0.5 + 0.5 * Math.sin(t * 2.1 + i * 0.8))));
      });
    };
  } else if (kind === "vault") {
    const cx = 1360, cy = 480;
    const nodes = [0,60,120,180,240,300].map((deg) => {
      const rad = deg * Math.PI / 180, x = cx + Math.cos(rad) * 310, y = cy + Math.sin(rad) * 310;
      return `<circle cx="${r2(x)}" cy="${r2(y)}" r="6" fill="#ffbf00"/>`;
    }).join("");
    body += `<circle cx="${cx}" cy="${cy}" r="540" fill="url(#${id}amb)" opacity=".62"/>
      <g class="r1" transform-origin="${cx} ${cy}">
        <circle cx="${cx}" cy="${cy}" r="370" fill="none" stroke="#284158" stroke-width="2" stroke-dasharray="14 18"/>
        <circle cx="${cx}" cy="${cy}" r="310" fill="none" stroke="#ffbf00" stroke-width="2.5" stroke-dasharray="95 190" opacity=".78"/>
        ${nodes}
      </g>
      <g class="r2" transform-origin="${cx} ${cy}">
        <circle cx="${cx}" cy="${cy}" r="245" fill="none" stroke="#365773" stroke-width="2" stroke-dasharray="6 14"/>
        <circle cx="${cx}" cy="${cy}" r="195" fill="none" stroke="#5fd197" stroke-width="2.5" stroke-dasharray="55 120" opacity=".82"/>
        <circle cx="${cx + 195}" cy="${cy}" r="7" fill="#5fd197"/><circle cx="${cx - 195}" cy="${cy}" r="7" fill="#5fd197"/>
      </g>
      <g class="r3" transform-origin="${cx} ${cy}">
        <circle cx="${cx}" cy="${cy}" r="122" fill="#0d1822" stroke="#ffbf00" stroke-width="3"/>
        <path d="M${cx-28} ${cy-8} v-22 a28 28 0 0 1 56 0 v22" fill="none" stroke="#ffbf00" stroke-width="5" stroke-linecap="round"/>
        <rect x="${cx-42}" y="${cy-8}" width="84" height="64" rx="10" fill="#132230" stroke="#ffbf00" stroke-width="3.5"/>
        <circle cx="${cx}" cy="${cy+23}" r="8" fill="#ffbf00"/>
      </g>`;
    sceneAnim = (t) => {
      set(svg.querySelector(".r1"), "transform", `rotate(${r2(t * 7.5)}deg)`);
      set(svg.querySelector(".r2"), "transform", `rotate(${r2(-t * 11.5)}deg)`);
      set(svg.querySelector(".r3"), "transform", `scale(${r2(1 + 0.028 * Math.sin(t * 1.9))})`);
    };
  } else if (kind === "fleet") {
    // Architectural trust constellation: central root pillar radiating golden trust rays to servers, partners, laptops
    const root = [1320, 440];
    const peers = [[960,260,"SERVER"],[1650,240,"PARTNER"],[1710,540,"GATEWAY"],[1480,710,"LAPTOP"],[1020,610,"API"]];
    const rays = peers.map(([x,y],i) => `<line class="ray" data-i="${i}" x1="${root[0]}" y1="${root[1]}" x2="${x}" y2="${y}" stroke="#ffbf00" stroke-width="2.5" stroke-dasharray="14 14" opacity=".75"/>`).join("");
    const cards = peers.map(([x,y,lbl],i) => `<g class="pn" data-i="${i}">
      <circle cx="${x}" cy="${y}" r="54" fill="url(#${id}amb)" opacity=".55"/>
      <rect x="${x-54}" y="${y-34}" width="108" height="68" rx="12" fill="#0c1721" stroke="#365874" stroke-width="2"/>
      <circle cx="${x}" cy="${y-6}" r="7" fill="#5fd197"/>
      <text x="${x}" y="${y+20}" text-anchor="middle" fill="#b9c8d6" font-family="Roboto Mono, monospace" font-size="14">${lbl}</text>
    </g>`).join("");
    body += `<circle cx="${root[0]}" cy="${root[1]}" r="520" fill="url(#${id}amb)" opacity=".58"/>
      <g class="mid-p">${rays}
      <circle class="pulse-r" cx="${root[0]}" cy="${root[1]}" r="110" fill="none" stroke="#ffbf00" stroke-width="2" opacity=".6"/>
      <circle cx="${root[0]}" cy="${root[1]}" r="68" fill="#0d1924" stroke="#ffbf00" stroke-width="3.5"/>
      <text x="${root[0]}" y="${root[1]+6}" text-anchor="middle" fill="#ffbf00" font-family="Roboto Mono, monospace" font-size="19" font-weight="500">ROOT CA</text>
      ${cards}</g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".mid-p"), "transform", `translate(${r2(-22 * e)}px, ${r2(-8 * e)}px)`);
      svg.querySelectorAll(".ray").forEach((ln) => set(ln, "strokeDashoffset", r2(-t * 58)));
      const pr = svg.querySelector(".pulse-r"), k = (t * 0.45) % 1;
      pr.setAttribute("r", r2(74 + k * 210));
      set(pr, "opacity", r2((1 - k) * 0.7));
      SIG.push(r2(k));
    };
  } else if (kind === "skyline") {
    const bld = (xs, base) => xs.map(([x,w,h]) => `<rect x="${x}" y="${base-h}" width="${w}" height="${h}" fill="#0a131b" stroke="#233b50" stroke-width="1.5"/>`).join("");
    const left = bld([[130,72,220],[212,92,335],[314,68,255],[392,112,405],[514,76,275],[600,62,185]], 840);
    const right = bld([[1220,76,245],[1306,112,420],[1428,82,315],[1520,108,370],[1638,72,265],[1720,96,295]], 840);
    body += `<circle cx="440" cy="460" r="300" fill="url(#${id}amb)" opacity=".48"/>
      <circle cx="1465" cy="440" r="340" fill="url(#${id}amb)" opacity=".55"/>
      <g class="far-p">${left}${right}<polygon points="0,840 1920,840 1920,1080 0,1080" fill="url(#${id}floor)"/>
      <line x1="0" y1="840" x2="1920" y2="840" stroke="#2c4860" stroke-width="2"/></g>
      <path d="M 450 450 Q 960 120 1470 430" fill="none" stroke="#ffbf00" stroke-width="4.5" stroke-dasharray="14 10" opacity=".88"/>
      <path d="M 450 450 Q 960 195 1470 430" fill="none" stroke="#5fd197" stroke-width="2.5" opacity=".48"/>
      <circle cx="450" cy="450" r="11" fill="#ffbf00"/><circle cx="1470" cy="430" r="11" fill="#ffbf00"/>
      <circle class="pkt1" cx="450" cy="450" r="10" fill="#fff3c4"/><circle class="pkt2" cx="450" cy="450" r="7.5" fill="#5fd197"/>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".far-p"), "transform", `translate(${r2(-18 * e)}px, 0px)`);
      const q = (u, y1) => [((1-u)*(1-u)*450 + 2*(1-u)*u*960 + u*u*1470), ((1-u)*(1-u)*450 + 2*(1-u)*u*y1 + u*u*430)];
      const [x1, y1] = q((t * 0.34) % 1, 120), [x2, y2] = q((1 - (t * 0.28) % 1), 195);
      svg.querySelector(".pkt1").setAttribute("cx", r2(x1)); svg.querySelector(".pkt1").setAttribute("cy", r2(y1));
      svg.querySelector(".pkt2").setAttribute("cx", r2(x2)); svg.querySelector(".pkt2").setAttribute("cy", r2(y2));
      SIG.push(r2(x1), r2(x2));
    };
  } else if (kind === "transit") {
    const ribs = [120,380,640,900,1160,1420,1680].map((x) => `<path d="M ${x} 0 Q ${x+130} 420 ${x-40} 920" fill="none" stroke="#1e3448" stroke-width="4.5" opacity=".68"/>`).join("");
    const beacons = [1020,1160,1300,1440,1580,1720].map((x,i) => `<g class="bcn" data-i="${i}"><circle cx="${x}" cy="645" r="38" fill="url(#${id}amb)"/><circle cx="${x}" cy="645" r="5" fill="#ffbf00"/></g>`).join("");
    body += `<circle cx="1520" cy="340" r="480" fill="url(#${id}amb)" opacity=".48"/>
      <g class="far-p">${ribs}<line x1="0" y1="645" x2="1920" y2="645" stroke="#243c52" stroke-width="2.5" opacity=".65"/>${beacons}</g>
      <g class="mid-p">
        <path class="arc" d="M 1220 420 Q 1490 215 1780 305" fill="none" stroke="#ffbf00" stroke-width="3.5" stroke-dasharray="10 10" opacity=".82"/>
        <rect x="1125" y="420" width="175" height="114" rx="11" fill="#0d1a25" stroke="#ffbf00" stroke-width="2.5"/>
        <rect x="1095" y="538" width="235" height="13" rx="6" fill="#274056"/>
        <rect class="scr" x="1142" y="438" width="141" height="76" rx="5" fill="#173347"/>
        <circle cx="1212" cy="476" r="14" fill="none" stroke="#5fd197" stroke-width="2.5"/>
      </g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".far-p"), "transform", `translate(${r2(-22 * e)}px, ${r2(-6 * e)}px)`);
      set(svg.querySelector(".mid-p"), "transform", `translate(${r2(-34 * e)}px, 0px)`);
      set(svg.querySelector(".arc"), "strokeDashoffset", r2(-t * 65));
      svg.querySelectorAll(".bcn").forEach((g) => {
        const i = Number(g.dataset.i);
        set(g, "opacity", r2(0.32 + 0.68 * (0.5 + 0.5 * Math.sin(t * 2.5 - i * 0.7))));
      });
      set(svg.querySelector(".scr"), "opacity", r2(0.75 + 0.25 * Math.sin(t * 2)));
    };
  } else if (kind === "threshold") {
    const planes = [0,1,2].map((i) => `<polygon points="${1140+i*88},140 ${1235+i*88},200 ${1235+i*88},880 ${1140+i*88},940" fill="url(#${id}glass)" stroke="${i===1?"#ffbf00":"#385874"}" stroke-width="${i===1?3.5:1.5}" opacity="${i===1?.95:.62}"/>`).join("");
    const streams = [270,380,490,600,710].map((y,i) => `<line class="st" data-i="${i}" x1="680" y1="${y}" x2="${i%2?1265:1840}" y2="${y}" stroke="${i%2?"#ff8c74":"#5fd197"}" stroke-width="${i%2?3:3.5}" stroke-dasharray="20 20" opacity=".86"/>`).join("");
    const stops = [380,600].map((y,i) => `<circle class="stp" data-i="${i}" cx="1265" cy="${y}" r="16" fill="none" stroke="#ff8c74" stroke-width="2.5"/>`).join("");
    body += `<circle cx="1290" cy="520" r="480" fill="url(#${id}amb)" opacity=".55"/>
      <circle cx="1630" cy="520" r="380" fill="url(#${id}ok)" opacity=".62"/>
      <g class="mid-p">${streams}${stops}${planes}</g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".mid-p"), "transform", `translate(${r2(-18 * e)}px, 0px)`);
      svg.querySelectorAll(".st").forEach((ln) => {
        const i = Number(ln.dataset.i);
        set(ln, "strokeDashoffset", r2(-t * (i % 2 ? 55 : 105)));
      });
      svg.querySelectorAll(".stp").forEach((c) => {
        const i = Number(c.dataset.i), k = (t * 0.9 + i * 0.5) % 1;
        c.setAttribute("r", r2(8 + k * 24));
        set(c, "opacity", r2((1 - k) * 0.85));
      });
    };
  } else {
    // horizon: calm dawn-gold architectural glass planes ascending in order
    const panes = [0,1,2,3].map((i) => `<g class="hp" data-i="${i}"><rect x="${910+i*215}" y="${330-i*42}" width="180" height="${460+i*42}" rx="14" fill="url(#${id}glass)" stroke="${i===3?"#ffbf00":"#2f4c66"}" stroke-width="${i===3?2.5:1.5}"/>
      <rect x="${936+i*215}" y="${366-i*42}" width="84" height="8" rx="4" fill="${i===3?"#ffbf00":"#5fd197"}" opacity=".85"/></g>`).join("");
    body += `<circle cx="1450" cy="400" r="580" fill="url(#${id}amb)" opacity=".6"/>
      <circle cx="1160" cy="640" r="440" fill="url(#${id}ok)" opacity=".38"/>
      <g class="far-p">${panes}<line x1="0" y1="795" x2="1920" y2="795" stroke="#ffbf00" stroke-width="2.5" opacity=".42"/></g>`;
    sceneAnim = (t, p, e) => {
      set(svg.querySelector(".far-p"), "transform", `translate(${r2(-22 * e)}px, ${r2(-8 * e)}px)`);
    };
  }
  svg.innerHTML = defs + body + `<g class="motes">${motes}</g>`;
  return {svg, update(t, p) {
    const e = 0.5 - 0.5 * Math.cos(Math.PI * p);
    sceneAnim(t, p, e);
    svg.querySelectorAll(".mote").forEach((m) => {
      const i = Number(m.dataset.i);
      const dy = -((t * (10 + (i % 4) * 5) + i * 37) % 160);
      set(m, "transform", `translate(${r2(Math.sin(t * 0.8 + i) * 14)}px, ${r2(dy)}px)`);
      set(m, "opacity", r2(0.14 + 0.24 * (0.5 + 0.5 * Math.sin(t * 1.4 + i * 1.3))));
    });
  }};
}

const MAKERS = {
  title(spec) {
    const el = h("div", "layer " + (spec.bg ?? "dark")), box = h("div", "title"), words = [];
    for (const line of spec.lines) {
      const ln = h("span", "line" + (line.cls ? " " + line.cls : ""));
      ln.style.fontSize = (line.size || 104) + "px";
      line.text.split(" ").forEach((w, j) => {
        const span = h("span", "w", rich(w));
        if (line.rule === j) { const r = h("span", "rule"); span.appendChild(r); words.push({el: r, rule: true, at: line.ruleAt ?? line.at + 1}); }
        ln.append(span, " ");
        words.push({el: span, at: line.at + j * (line.stagger ?? 0.14), out: line.out});
      });
      box.appendChild(ln);
    }
    el.appendChild(box);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t);
      for (const w of words) {
        if (w.rule) { set(w.el, "transform", `scaleX(${r2(ramp(local, w.at, 0.8, INOUT))})`); continue; }
        let k = ramp(local, w.at, 0.45);
        if (w.out != null) k *= 1 - ramp(local, w.out, 0.35, INOUT);
        rise(w.el, k, 14);
      }
    }};
  },

  diagram(spec) {
    const el = h("div", "layer " + (spec.bg || "paper")), cam = h("div", "cam"), items = [];
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "lines");
    cam.appendChild(svg);
    for (const it of spec.items) {
      if (it.kind === "line") {
        const ln = document.createElementNS("http://www.w3.org/2000/svg", "line");
        Object.entries({x1: it.x1, y1: it.y1, x2: it.x2, y2: it.y2, stroke: it.color || "#9eabb6", "stroke-width": it.width || 4, "stroke-linecap": "round"})
          .forEach(([k, v]) => ln.setAttribute(k, v));
        const len = Math.hypot(it.x2 - it.x1, it.y2 - it.y1);
        ln.style.strokeDasharray = len;
        svg.appendChild(ln);
        items.push({it, el: ln, len});
        continue;
      }
      const e = h("div", it.kind, rich(it.text) + (it.sub ? `<small>${rich(it.sub)}</small>` : ""));
      if (it.cls) e.classList.add(...it.cls.split(" "));
      if (it.style) Object.assign(e.style, it.style);
      Object.assign(e.style, {left: it.x + "px", top: it.y + "px", width: it.w ? it.w + "px" : ""});
      cam.appendChild(e);
      items.push({it, el: e});
    }
    el.appendChild(cam);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t);
      const c = camera(spec.camera, local);
      camTransform(cam, c.s, c.fx, c.fy);
      for (const {it, el: e, len} of items) {
        let k = ramp(local, it.at, it.dur ?? 0.6);
        const gone = it.out != null ? 1 - ramp(local, it.out, 0.4, INOUT) : 1;
        if (it.kind === "line") {
          set(e, "strokeDashoffset", r2(len * (1 - ramp(local, it.at, it.dur ?? 0.8, INOUT))));
          set(e, "opacity", r2(gone));
          if (it.recolor) e.setAttribute("stroke", local >= it.recolor[0] ? it.recolor[1] : it.color || "#9eabb6");
          SIG.push(e.getAttribute("stroke"));
          continue;
        }
        k *= gone;
        if (it.dim != null) k *= 1 - 0.65 * ramp(local, it.dim, 0.8, INOUT);
        if (it.dx) { set(e, "opacity", r2(k)); set(e, "transform", `translate(${r2((1 - ramp(local, it.at, it.dur ?? 1.2, INOUT)) * it.dx)}px, 0)`); }
        else rise(e, k, it.kind === "tag" ? 8 : 18);
      }
    }};
  },

  story(spec) {
    const el = h("div", "layer story-layer");
    const img = h("img", "story-plate");
    img.src = spec.src;
    PENDING.push(img.decode().catch(() => {}));
    el.append(img);
    const ui = storyChrome(el, spec);
    const a = spec.from || {s: 1.03, x: 0, y: 0};
    const b = spec.to || {s: 1.11, x: -18, y: -8};
    const dur = Math.max(0.1, spec.end - spec.start);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t, spec.fadeIn ?? 0.6, spec.fadeOut ?? 0.5);
      const p = Math.min(1, Math.max(0, local / dur));
      const e = 0.5 - 0.5 * Math.cos(Math.PI * p);
      const s = lerp(a.s, b.s, e), x = lerp(a.x, b.x, e), y = lerp(a.y, b.y, e);
      set(img, "transform", `translate(${r2(x)}px, ${r2(y)}px) scale(${r2(s * 1000) / 1000})`);
      ui.update(local);
    }};
  },

  cinema(spec) {
    const el = h("div", "layer story-layer");
    const bg = cinemaBackdrop(spec.kind || "horizon");
    el.appendChild(bg.svg);
    const ui = storyChrome(el, spec);
    const dur = Math.max(0.1, spec.end - spec.start);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t, spec.fadeIn ?? 0.6, spec.fadeOut ?? 0.5);
      bg.update(local, Math.min(1, Math.max(0, local / dur)));
      ui.update(local);
    }};
  },

  section(spec) {
    const el = h("div", "layer dark"), i = h("div", "index", esc(spec.index)), r = h("div", "srule"), s = h("div", "stitle", esc(spec.title));
    el.append(i, r, s);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t, 0.25, 0.3);
      rise(i, ramp(local, 0.1, 0.4), 10);
      set(r, "transform", `scaleX(${r2(ramp(local, 0.15, 0.55, INOUT))})`);
      rise(s, ramp(local, 0.2, 0.5), 18);
    }};
  },

  window(spec) {
    const el = h("div", spec.overlay ? "layer" : "layer dark"), cam = h("div", "cam"), win = h("div", "win"), bar = h("div", "bar", "<i></i>" + esc(spec.title || ""));
    const w = spec.scene ? spec.scene.w : spec.w, ht = spec.scene ? spec.scene.h : spec.h;
    const content = h("div", "content" + (spec.term ? " term" : ""));
    Object.assign(content.style, {width: w + "px", height: ht + "px"});
    const box = spec.box || {x: (W - w) / 2, y: (H - ht - BAR) / 2, w};
    const sc = box.w / w;
    Object.assign(win.style, {left: box.x + "px", top: box.y + "px", width: w + "px", transformOrigin: "0 0"});
    win.append(bar, content);
    let img, cursor, ring;
    if (spec.scene) {
      img = h("img");
      cursor = h("div", "cursor", '<svg viewBox="0 0 30 30" width="30" height="30"><path d="M4 2 L4 24 L10 18.5 L14.5 28 L18.5 26.2 L14 17 L22 17 Z" fill="#fff" stroke="#111c26" stroke-width="2" stroke-linejoin="round"/></svg>');
      ring = h("div", "ring");
      content.append(img, ring, cursor);
    }
    cam.appendChild(win);
    if (!spec.noMark && window.SPEC.logo) cam.appendChild(h("div", "mark", logo()));
    el.appendChild(cam);
    let shown = null, termHTML = null;
    return {el, update(t) {
      const local = t - spec.start, st = local + (spec.offset || 0);
      if (spec.layerFade !== false) fades(spec, el, t, spec.bgFade ?? 0.3, 0.3);
      const k = spec.enter === "rise" ? ramp(local, 0, 0.9) : 1;
      set(win, "transform", `translateY(${r2((1 - k) * 70)}px) scale(${r2(sc * 10000) / 10000})`);
      set(win, "opacity", r2(spec.enter === "rise" ? Math.min(1, k * 1.4) : 1));
      const c = camera(spec.camera, local);
      camTransform(cam, c.s, box.x + c.fx * sc, box.y + (BAR + c.fy) * sc);
      if (spec.scene) {
        const frames = spec.scene.frames;
        let f = frames[0];
        for (const x of frames) { if (x.t <= st) f = x; else break; }
        if (shown !== f.src) { shown = f.src; img.src = f.src; PENDING.push(img.decode().catch(() => {})); }
        SIG.push(f.src);
        const keys = spec.scene.cursor || [];
        let pos = null, click = null;
        for (let i = 0; i < keys.length; i++) {
          const key = keys[i];
          if (key.click != null && st >= key.t) click = key.t;
          if (st >= key.t) { pos = key; continue; }
          if (pos && key.move && st >= key.t - key.move) {
            const m = ramp(st, key.t - key.move, key.move, INOUT);
            pos = {x: lerp(pos.x, key.x, m), y: lerp(pos.y, key.y, m), hide: false};
          }
          break;
        }
        if (!pos || pos.hide) set(cursor, "opacity", 0);
        else { set(cursor, "opacity", 1); set(cursor, "transform", `translate(${r2(pos.x - 4)}px, ${r2(pos.y - 2)}px)`); }
        const rk = click == null ? 1 : ramp(st, click, 0.5);
        set(ring, "opacity", r2(click == null || !pos ? 0 : (1 - rk) * 0.95));
        if (pos) set(ring, "transform", `translate(${r2(pos.x)}px, ${r2(pos.y)}px) scale(${r2(0.4 + rk * 0.8)})`);
      } else {
        let out = "";
        for (const line of spec.lines) {
          if (st < line.t) break;
          if (line.kind === "cmd") {
            const n = Math.min(line.text.length, Math.floor((st - line.t) * (line.cps || 16)));
            const typing = n < line.text.length;
            const blink = Math.floor(st * 2) % 2 === 0;
            const last = !spec.lines.some((l) => l !== line && l.kind === "cmd" && l.t > line.t && st >= l.t);
            out += `<div class="cmd">${esc(line.text.slice(0, n))}${typing || (last && blink) ? '<span class="caret"></span>' : ""}</div>`;
            if (typing) break;
          } else out += `<div class="${line.kind || ""}">${esc(line.text)}</div>`;
        }
        if (termHTML !== out) { termHTML = out; content.innerHTML = out; }
        SIG.push(out);
      }
    }};
  },

  lower(spec) {
    const el = h("div", "layer"), card = h("div", "lower", rich(spec.text));
    el.appendChild(card);
    return {el, update(t) {
      const k = ramp(t, spec.start, 0.5) * (1 - ramp(t, spec.end - 0.4, 0.4, INOUT));
      rise(card, k, 20);
    }};
  },

  trust(spec) {
    const el = h("div", "layer dark"), box = h("div", "trust"), lines = [];
    for (const l of spec.lines) { const d = h("div", l.cls || "t", rich(l.text)); box.appendChild(d); lines.push({el: d, at: l.at}); }
    el.appendChild(box);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t, 0.4, 0.3);
      for (const l of lines) rise(l.el, ramp(local, l.at, 0.6), 16);
    }};
  },

  close(spec) {
    const el = h("div", "layer dark"), box = h("div", "close");
    const parts = [h("div", "logo", logo()), h("div", "name", esc(spec.name)), h("div", "sig", esc(spec.sig)), h("div", "url", esc(spec.url))];
    const rule = h("div", "crule");
    box.append(...parts.slice(0, 3), rule, parts[3]);
    el.appendChild(box);
    const black = h("div", "black");
    el.appendChild(black);
    return {el, update(t) {
      const local = t - spec.start;
      fades(spec, el, t, 0.5, 0);
      parts.forEach((p, i) => rise(p, ramp(local, 0.3 + i * 0.6, 0.7), 14));
      set(rule, "transform", `scaleX(${r2(ramp(local, 2.6, 1.0, INOUT))})`);
      set(black, "opacity", r2(ramp(t, spec.end - 1.4, 1.4, INOUT)));
    }};
  },

  marker(spec) {
    const el = h("div", "layer"), m = h("div", "marker", spec.html);
    el.appendChild(m);
    return {el, update(t) { rise(m, ramp(t, spec.start, 0.4) * (1 - ramp(t, spec.end - 0.3, 0.3)), 8); }};
  },

  black(spec) {
    const el = h("div", "layer"), b = h("div", "black");
    el.appendChild(b);
    return {el, update(t) { set(b, "opacity", r2(lerp(spec.from, spec.to, ramp(t, spec.start, spec.end - spec.start, INOUT)))); }};
  },

  draft(spec) {
    const el = h("div", "layer"), d = h("div", "draft", "DRAFT" + (spec.note ? " · " + esc(spec.note) : ""));
    el.appendChild(d);
    return {el, update() {}};
  },
};

let LAYERS = [];
window.load = async (spec) => {
  window.SPEC = spec;
  // A window that opens while another is on screen (a split frame) is laid over it, without a background of its own.
  spec.layers.forEach((l, i) => {
    if (l.type === "window" && spec.layers.slice(0, i).some((o) => o.type === "window" && o.start < l.end && l.start < o.end && o.start <= l.start)) l.overlay = true;
  });
  LAYERS = spec.layers.map((s) => ({spec: s, ...MAKERS[s.type](s)}));
  for (const l of LAYERS) FRAME.appendChild(l.el);
  await document.fonts.ready;
  return LAYERS.length;
};
window.seek = async (t) => {
  SIG = [];
  PENDING = [];
  for (const l of LAYERS) {
    const on = t >= l.spec.start && t < l.spec.end;
    set(l.el, "visibility", on ? "visible" : "hidden");
    if (on) l.update(t);
  }
  await Promise.all(PENDING);
  return SIG.join("|");
};
// Text outside the title-safe area (5% in from each edge) at time t: words a television or a cropped player could cut off.
window.offscreen = (t) => {
  const bad = [];
  for (const l of LAYERS) {
    if (!(t >= l.spec.start && t < l.spec.end) || l.spec.type === "window") continue;
    for (const e of l.el.querySelectorAll(".w, .lower, .stitle, .index, .t, .m, .last, .name, .sig, .url, .quote, .box, .tag, .note, .marker, .story-eyebrow, .story-sub, .story-pill")) {
      const r = e.getBoundingClientRect();
      if (!r.width || getComputedStyle(e).opacity === "0") continue;
      if (r.left < 96 || r.right > W - 96 || r.top < 54 || r.bottom > H - 54) bad.push(`${e.innerText.trim().slice(0, 40)} (${Math.round(r.left)},${Math.round(r.top)}–${Math.round(r.right)},${Math.round(r.bottom)})`);
    }
  }
  return bad;
};
// The texts on screen at time t, for the review: what a viewer can read, and nothing else.
window.texts = (t) => LAYERS.filter((l) => t >= l.spec.start && t < l.spec.end).map((l) => l.el.innerText.trim()).filter(Boolean);
