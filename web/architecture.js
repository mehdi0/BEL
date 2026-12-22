// --------------------------------------------------------------- architecture map (isometric SVG)
// Everything drawn here comes from DATA.architecture, which is read from the analysed code only. Outside systems are closed
// boxes: the code gives their name and the lines that use them, nothing else.
const ISO = (x, y, z = 0) => [(x + y) * 34.64, (y - x) * 20 - z * 30];
const pts = (a) => a.map((p) => p.map((n) => n.toFixed(1)).join(",")).join(" ");
const KIND_LABEL = { database: "database", http: "HTTP service", queue: "queue", cache: "cache", mail: "mail", llm: "language model", cloud: "cloud service",
  payment: "payments", program: "program on the host", directory: "directory", search: "search engine", message: "messaging", identity: "identity provider",
  secrets: "secret store", remote: "remote server", monitoring: "monitoring" };
const PROT = { protected: ["check seen", "g"], none: ["no check seen", "r"], verify: ["to verify", "a"], local: ["local", "v"] };
const EKIND = { http: "HTTP", tool: "AI tool", message: "message", command: "command line", function: "no caller" };
const THEMES = {
  dark: { text: "#d6dfeb", dim: "#7b8aa3", halo: "#05070b", floor: "rgba(57,197,255,.06)", floorLine: "#39c5ff", link: "#5f7090", red: "#ff3b5c", grid: "rgba(120,150,190,.09)",
    comp: ["#24415f", "#162a41", "#1c3450", "#39c5ff"], hot: ["#5a2436", "#3a1522", "#48192a", "#ff3b5c"], out: ["#3b3560", "#262044", "#2f2951", "#a78bfa"],
    actor: ["#1f5a4a", "#123a2f", "#184839", "#2ee6a6"], fn: ["#22364d", "#152435", "#1b2d42", "#6f88a8"], entry: ["#1d5470", "#123649", "#17455c", "#39c5ff"], site: ["#5b4720", "#3a2d12", "#4a3a19", "#ffb020"] },
  light: { text: "#0f1b2d", dim: "#55637a", halo: "#ffffff", floor: "#eef6fb", floorLine: "#2f7fb0", link: "#8391a7", red: "#d92b48", grid: "#e6ebf2",
    comp: ["#d5e8f5", "#a9cbe0", "#bfdaeb", "#2f7fb0"], hot: ["#fbd3da", "#eba3b0", "#f3bbc5", "#d92b48"], out: ["#e2dcf8", "#beb3e6", "#d0c8ef", "#6f58c9"],
    actor: ["#cdf0e2", "#9fd6c0", "#b6e3d1", "#17875f"], fn: ["#e4eaf2", "#c0cad8", "#d2dae5", "#64748b"], entry: ["#cfe9f7", "#9ccbe4", "#b5daee", "#1b78a8"], site: ["#fbe8c2", "#e6c98a", "#f0d8a6", "#a86d06"] } };
const clip = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1) + "\u2026" : String(s));

function prism(x, y, w, d, h, c) {
  const a = ISO(x - w / 2, y - d / 2, h), b = ISO(x + w / 2, y - d / 2, h), e = ISO(x + w / 2, y + d / 2, h), f = ISO(x - w / 2, y + d / 2, h);
  const e0 = ISO(x + w / 2, y + d / 2), f0 = ISO(x - w / 2, y + d / 2), a0 = ISO(x - w / 2, y - d / 2);
  return `<polygon points="${pts([a, f, f0, a0])}" fill="${c[1]}"/><polygon points="${pts([f, e, e0, f0])}" fill="${c[2]}"/>
    <polygon points="${pts([a, b, e, f])}" fill="${c[0]}" stroke="${c[3]}" stroke-width="1.3" stroke-linejoin="round"/>
    <polyline points="${pts([a0, f0, e0])}" fill="none" stroke="${c[3]}" stroke-opacity=".45" stroke-width="1"/><line x1="${f[0]}" y1="${f[1]}" x2="${f0[0]}" y2="${f0[1]}" stroke="${c[3]}" stroke-opacity=".6"/>`;
}
function cylinder(x, y, r, h, c) {
  const [cx, cy] = ISO(x, y, h), [, by] = ISO(x, y), rx = r * 49, ry = r * 28.3;
  const ring = (k) => `<path d="M${cx - rx},${cy + (by - cy) * k} a${rx},${ry} 0 0 0 ${2 * rx},0" fill="none" stroke="${c[3]}" stroke-opacity=".5"/>`;
  return `<path d="M${cx - rx},${cy} V${by} a${rx},${ry} 0 0 0 ${2 * rx},0 V${cy} Z" fill="${c[2]}" stroke="${c[3]}" stroke-opacity=".6"/>${ring(0.35)}${ring(0.7)}
    <ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="${c[0]}" stroke="${c[3]}" stroke-width="1.3"/>`;
}
function person(x, y, c) {
  const [cx, cy] = ISO(x, y);
  return `<ellipse cx="${cx}" cy="${cy}" rx="26" ry="13" fill="${c[1]}"/><path d="M${cx - 17},${cy} q0,-34 17,-34 q17,0 17,34 q-17,9 -34,0 Z" fill="${c[2]}" stroke="${c[3]}" stroke-width="1.3"/>
    <circle cx="${cx}" cy="${cy - 45}" r="12" fill="${c[0]}" stroke="${c[3]}" stroke-width="1.3"/>`;
}
let labelLayer = null, faint = false;            // faint: the box is not part of what the user selected
const off = (on, svg) => (on ? `<g class="off">${svg}</g>` : svg);
function label(x, y, dy, text, sub, T, size = 12.5) {
  const [cx, cy] = ISO(x, y); let h = "";
  const line = (t, off, s, col, w) => `<text x="${cx}" y="${cy + off}" text-anchor="middle" font-size="${s}" font-weight="${w}" fill="${col}" stroke="${T.halo}" stroke-width="4" stroke-linejoin="round" paint-order="stroke">${esc(t)}</text>`;
  h += line(text, dy, size, T.text, 700);
  if (sub) h += line(sub, dy + size + 2, size - 2.5, T.dim, 400);
  if (labelLayer) { labelLayer.push(off(faint, h)); return ""; }
  return h;
}
function mark(x, y, h, t, col) {               // a sign on the top face
  const [cx, cy] = ISO(x, y, h);
  return `<text x="${cx}" y="${cy + 8}" text-anchor="middle" font-size="23" font-weight="800" fill="${col}">${esc(t)}</text>`;
}
function badge(x, y, h, n, col) {
  const [cx, cy] = ISO(x, y, h);
  return `<g><circle cx="${cx}" cy="${cy}" r="11" fill="${col}"/><text x="${cx}" y="${cy + 4}" text-anchor="middle" font-size="11" font-weight="800" fill="#fff">${n}</text></g>`;
}
// a link follows the grid: first along x, then along y; it stops at the edge of the box
function route(a, b, red, T, shift = 0, light = false) {
  const ay = a.y + shift, by = b.y, half = (o) => (o.w || 1.4) / 2 + 0.12;
  let path;
  if (Math.abs(ay - by) < 0.05) { const s = Math.sign(b.x - a.x) || 1; path = [[a.x + s * half(a), ay], [b.x - s * half(b), by]]; }
  else if (Math.abs(a.x - b.x) < 0.05) { const s = Math.sign(by - ay); path = [[a.x, ay + s * half(a)], [b.x, by - s * half(b)]]; }
  else {
    const mid = b.x > a.x ? b.x - half(b) - 0.55 - shift * 0.4 : a.x + half(a) + 0.4 + shift * 0.4, s = Math.sign(b.x - mid) || 1;
    path = [[a.x + (mid > a.x ? half(a) : -half(a)), ay], [mid, ay], [mid, by], [b.x - s * half(b), by]];
  }
  const P = path.map(([x, y]) => ISO(x, y)), n = path.length, [ex, ey] = path[n - 1], [px, py] = path[n - 2];
  const dx = Math.sign(+(ex - px).toFixed(3)), dy = Math.sign(+(ey - py).toFixed(3)), k = 0.26;
  const tri = [ISO(ex, ey), ISO(ex - dx * k + dy * k * 0.55, ey - dy * k + dx * k * 0.55), ISO(ex - dx * k - dy * k * 0.55, ey - dy * k - dx * k * 0.55)];
  const col = red ? T.red : T.link;
  return `<polyline points="${pts(P)}" fill="none" stroke="${col}" stroke-width="${red ? 2.6 : light ? 1.1 : 1.6}" stroke-linejoin="round" ${red ? 'class="flow"' : `stroke-opacity="${light ? 0.55 : 0.8}"`}/>
    <polygon points="${pts(tri)}" fill="${col}"/>`;
}
function floor(x0, y0, x1, y1, title, T) {
  const p = [ISO(x0, y0), ISO(x1, y0), ISO(x1, y1), ISO(x0, y1)], [tx, ty] = ISO(x0, y1);
  return `<polygon points="${pts(p)}" fill="${T.floor}" stroke="${T.floorLine}" stroke-width="1.6" stroke-dasharray="7 6" stroke-linejoin="round"/>
    <g transform="matrix(.866,-.5,.866,.5,${tx},${ty})"><text x="10" y="19" font-size="15" font-weight="800" fill="${T.floorLine}">${esc(clip(title, 40))}</text></g>`;
}
function bounds(nodes) {
  let a = 1e9, b = 1e9, c = -1e9, d = -1e9;
  for (const n of nodes) { const [x, y] = ISO(n.x, n.y); a = Math.min(a, x - 95); c = Math.max(c, x + 95); b = Math.min(b, y - 95); d = Math.max(d, y + 70); }
  return [a, b, c - a, d - b];
}
function ranks(ids, links, first) {            // distance from the entries, along the calls
  const next = {}; for (const l of links) (next[l.from] ||= []).push(l.to);
  const r = {}; let level = ids.filter((i) => first.has(i)); if (!level.length) level = ids.slice(0, 1);
  for (let k = 0; level.length; k++) {
    for (const i of level) r[i] = k;
    level = [...new Set(level.flatMap((i) => next[i] || []))].filter((i) => ids.includes(i) && r[i] === undefined);
  }
  for (const i of ids) if (r[i] === undefined) r[i] = 0;
  return r;
}
function columns(ids, r, x0, dx, dy, per) {    // rank -> one or more columns of at most `per` boxes
  const pos = {}; let x = x0; const max = Math.max(0, ...ids.map((i) => r[i]));
  for (let k = 0; k <= max; k++) {
    const col = ids.filter((i) => r[i] === k); if (!col.length) continue;
    for (let c = 0; c < col.length; c += per) {
      const part = col.slice(c, c + per);
      part.forEach((id, i) => (pos[id] = { x, y: (i - (part.length - 1) / 2) * dy }));
      x += dx;
    }
  }
  return [pos, x - dx];
}

// ---- level 1: the software among the systems it talks to
// What the list selected, as parts of the drawing: its functions, components, links and external systems
function archFocus() {
  const A = DATA.architecture; if (!arch.focus || !selected) return null;
  const out = (file, line) => A.outside.filter((o) => o.uses.some((u) => u.file === file && u.line === line)).map((o) => o.id);
  const of = (file) => A.components.find((c) => c.files.includes(file))?.id;
  if (selected.kind === "finding") {
    const f = DATA.findings.find((x) => x.id === selected.id); if (!f) return null;
    const ls = A.links.filter((l) => l.findings?.includes(f.id)), fns = new Set(A.functions.filter((x) => x.findings.includes(f.id)).map((x) => x.id));
    const boxes = new Set([...ls.flatMap((l) => [l.from, l.to]), ...A.components.filter((c) => c.findings.includes(f.id)).map((c) => c.id), ...out(f.file, f.line)]);
    return { fns, boxes, links: new Set(ls.map((l) => l.from + ">" + l.to)), home: of(f.file), bad: true, count: 1, name: `the flow of ${f.classification?.id || "the finding"}` };
  }
  const s = [...DATA.safe_sites, ...(DATA.undecided_sites || [])].find((x) => x.site === selected.id);
  if (selected.kind !== "site" || !s || !of(s.file)) return null;
  const fn = A.functions.filter((x) => x.file === s.file && x.line <= s.line).sort((a, b) => b.line - a.line)[0];
  return { fns: new Set(fn ? [fn.id] : []), boxes: new Set([of(s.file), ...out(s.file, s.line)]), links: new Set(), home: of(s.file), bad: false, count: 0, name: `${s.file.split("/").pop()}:${s.line}` };
}
// called when the list changes the selection: the drawing follows it
function archSelect() {
  arch.focus = true;
  const F = archFocus(), move = arch.comp && F?.home && F.home !== arch.comp;
  if (!F) arch.focus = false;
  if (move) arch.comp = F.home;
  archRender(!!move);
}

function sceneTop(A, T, F) {
  labelLayer = [];
  const ids = A.components.filter((c) => c.functions || c.entries).map((c) => c.id), first = new Set(A.links.filter((l) => l.kind === "entry").map((l) => l.to));
  const [pos, last] = columns(ids, ranks(ids, A.links.filter((l) => l.kind === "call"), first), 5, 3.6, 3, 5);
  const ys = ids.map((i) => pos[i].y), y0 = Math.min(0, ...ys) - 1.7, y1 = Math.max(0, ...ys) + 2.3;
  A.actors.forEach((a, i) => (pos[a.id] = { x: 0.6, y: (i - (A.actors.length - 1) / 2) * 3.4, w: 1 }));
  const outs = A.outside.slice(0, 24), per = Math.max(4, Math.ceil(outs.length / 3));
  outs.forEach((o, i) => { const c = Math.floor(i / per), n = Math.min(per, outs.length - c * per); pos[o.id] = { x: last + 4.8 + c * 4.6, y: ((i % per) - (n - 1) / 2) * 3.3 + c * 1.1 }; });
  let h = floor(3, y0, last + 1.9, y1, A.name, T);
  const seen = {};
  for (const red of [false, true]) for (const l of A.links) {
    const mine = F?.links.has(l.from + ">" + l.to);
    const a = pos[l.from], b = pos[l.to]; if (!a || !b || !!(F ? mine : l.finding) !== red) continue;
    const k = (seen[l.from] = (seen[l.from] || 0) + 1);
    h += `<g class="lk" data-f="${esc(l.from)}" data-t="${esc(l.to)}">${off(F && !mine, route(a, b, red, T, ((k % 5) - 2) * 0.13))}</g>`;
  }
  const boxes = [];
  for (const a of A.actors) boxes.push([pos[a.id], (faint = !!F && !F.boxes.has(a.id), "") + `<g class="hit${faint ? " off" : ""}" data-a="actor" data-id="${esc(a.id)}">${person(pos[a.id].x, pos[a.id].y, T.actor)}${label(pos[a.id].x, pos[a.id].y, 28, a.name, a.note, T)}</g>`]);
  for (const c of A.components) {
    const p = pos[c.id]; if (!p) continue;
    faint = !!F && !F.boxes.has(c.id);
    const n = arch.live ? c.files.reduce((t, f) => t + (arch.live[f] || 0), 0) : F && !faint ? F.count : c.findings.length, hh = 0.7 + Math.min(1, Math.sqrt(c.functions) / 9);
    boxes.push([p, `<g class="hit${arch.busy && c.files.includes(arch.busy) ? " busy" : ""}${faint ? " off" : ""}" data-a="comp" data-id="${esc(c.id)}">${prism(p.x, p.y, 1.5, 1.5, hh, n ? T.hot : T.comp)}
      ${n ? badge(p.x, p.y, hh, n, T.red) : ""}${label(p.x, p.y, 40, clip(c.name, 26), `${c.functions} functions${c.entries ? `, ${c.entries} entries` : ""}`, T)}</g>`]);
  }
  for (const o of outs) {
    const p = pos[o.id], db = o.kind === "database" || o.kind === "cache" || o.kind === "search";
    faint = !!F && !F.boxes.has(o.id);
    boxes.push([p, `<g class="hit${faint ? " off" : ""}" data-a="out" data-id="${esc(o.id)}">${db ? cylinder(p.x, p.y, 0.62, 0.95, T.out) : prism(p.x, p.y, 1.25, 1.25, o.kind === "program" ? 0.5 : 0.95, T.out)}
      ${mark(p.x, p.y, db ? 0.95 : o.kind === "program" ? 0.5 : 0.95, "?", T.out[3])}${label(p.x, p.y, 38, clip(o.name, 28), KIND_LABEL[o.kind] || o.kind, T)}</g>`]);
  }
  faint = false;
  return [h + paint(boxes), bounds([...Object.values(pos), { x: 3, y: y1 }, { x: last + 1.9, y: y0 }])];
}
function paint(b) {
  const h = b.sort((p, q) => p[0].y - p[0].x - (q[0].y - q[0].x)).map((x) => x[1]).join(""), l = (labelLayer || []).join("");
  labelLayer = null; return `${h}<g pointer-events="none">${l}</g>`;
}

// ---- level 2: inside one component, the calls between its functions
function sceneComp(A, id, T, hot, F) {
  labelLayer = [];
  const C = A.components.find((c) => c.id === id), all = A.functions.filter((f) => f.component === id);
  const deg = {}; for (const c of A.calls) { deg[c.from] = (deg[c.from] || 0) + 1; deg[c.to] = (deg[c.to] || 0) + 1; }
  const fns = [...all].sort((a, b) => (F ? F.fns.has(b.id) - F.fns.has(a.id) : 0) || (b.findings.length > 0) - (a.findings.length > 0) || !!b.entry - !!a.entry || b.sites - a.sites || (deg[b.id] || 0) - (deg[a.id] || 0)).slice(0, 60);
  fns.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  const ids = fns.map((f) => f.id), S = new Set(ids), inner = A.calls.filter((c) => S.has(c.from) && S.has(c.to));
  const called = new Set(inner.map((c) => c.to)), first = new Set(fns.filter((f) => f.entry || !called.has(f.id)).map((f) => f.id));
  const [pos, last] = columns(ids, ranks(ids, inner, first), 5, 3.4, 2.1, 10);
  for (const p of Object.values(pos)) p.w = 1.5;
  const ys = Object.values(pos).map((p) => p.y), y0 = Math.min(...ys, 0) - 1.3, y1 = Math.max(...ys, 0) + 1.5;
  const byFn = Object.fromEntries(A.functions.map((f) => [f.id, f])), left = {}, right = {}, links = [];
  const name = (cid) => A.components.find((c) => c.id === cid)?.name || cid;
  for (const c of A.calls) {
    const a = byFn[c.from], b = byFn[c.to];
    if (S.has(c.from) && b && b.component !== id) { (right[b.component] ||= { id: b.component, a: "comp", name: name(b.component), sub: "component", col: T.comp }); links.push([c.from, b.component]); }
    if (S.has(c.to) && a && a.component !== id) { (left[a.component] ||= { id: a.component, a: "comp", name: name(a.component), sub: "component", col: T.comp }); links.push(["L" + a.component, c.to]); }
  }
  for (const o of A.outside) for (const u of o.uses) if (S.has(u.function)) { (right[o.id] ||= { id: o.id, a: "out", name: o.name, sub: KIND_LABEL[o.kind] || o.kind, col: T.out, q: 1 }); links.push([u.function, o.id]); }
  const L = Object.values(left), R = Object.values(right);
  L.forEach((n, i) => (pos["L" + n.id] = { x: 0.6, y: (i - (L.length - 1) / 2) * 3, w: 1.2 }));
  R.forEach((n, i) => (pos[n.id] = { x: last + 4.4 + Math.floor(i / 8) * 3, y: ((i % 8) - (Math.min(8, R.length - Math.floor(i / 8) * 8) - 1) / 2) * 3, w: 1.2 }));
  let h = floor(3.2, y0, last + 1.7, y1, C.name, T); const seen = {}, done = new Set();
  const draw = (a, b, red) => {
    const k = a + ">" + b; if (done.has(k) || !pos[a] || !pos[b]) return; done.add(k);
    const n = (seen[a] = (seen[a] || 0) + 1); h += `<g class="lk" data-f="${esc(a.replace(/^Lc:/, "c:"))}" data-t="${esc(b)}">${off(F && !red, route(pos[a], pos[b], red, T, ((n % 5) - 2) * 0.1, true))}</g>`;
  };
  for (const c of inner) if (hot.has(c.from) && hot.has(c.to)) draw(c.from, c.to, true);
  const mine = ([a, b]) => F?.bad && (a.startsWith("Lc:") ? F.links.has(a.slice(1) + ">" + id) && F.fns.has(b) : F.links.has(id + ">" + b) && F.fns.has(a));
  if (F) for (const l of links) if (mine(l)) draw(l[0], l[1], true);
  for (const c of inner) draw(c.from, c.to, false);
  for (const [a, b] of links) draw(a, b, false);
  const boxes = fns.map((f) => {
    faint = !!F && !F.fns.has(f.id);
    const nf = F && !faint ? F.count : f.findings.length;
    const p = pos[f.id], c = nf ? T.hot : f.entry ? T.entry : f.sites ? T.site : T.fn;
    return [p, `<g class="hit${faint ? " off" : ""}" data-a="fn" data-id="${f.id}">${prism(p.x, p.y, 1.5, 0.9, 0.3, c)}${nf ? badge(p.x + 0.55, p.y, 0.3, nf, T.red) : ""}
      ${label(p.x, p.y, 25, clip(f.name.length > 24 ? f.name.split(/[.#]/).pop() || f.name : f.name, 24), "", T, 11)}</g>`];
  });
  for (const n of [...L.map((n) => [n, "L" + n.id]), ...R.map((n) => [n, n.id])]) {
    faint = !!F && !F.boxes.has(n[0].id);
    const p = pos[n[1]]; boxes.push([p, `<g class="hit${faint ? " off" : ""}" data-a="${n[0].a}" data-id="${esc(n[0].id)}">${prism(p.x, p.y, 1.2, 1.2, 0.7, n[0].col)}${n[0].q ? mark(p.x, p.y, 0.7, "?", T.out[3]) : ""}${label(p.x, p.y, 34, clip(n[0].name, 22), n[0].sub, T, 11.5)}</g>`]);
  }
  faint = false;
  return [h + paint(boxes), bounds([...Object.values(pos), { x: 3.2, y: y1 }, { x: last + 1.7, y: y0 }]), all.length - fns.length];
}

// ---- one finding: from where the attacker comes in to the vulnerable point
function flowSvg(f, theme) {
  const T = THEMES[theme], v = f.attack_vector || {}, steps = [{ t: "Attacker", s: v.channel || "input", k: "actor" }], A = DATA.architecture;
  for (const [i, s] of f.trace.entries()) {
    const had = steps.length; if (!["entry", "call", "sink", "writer"].includes(s.kind)) continue;
    const at = `${s.file.split("/").pop()}:${s.line}`;
    if (s.kind === "entry") steps.push({ t: clip(f.entry.replace(/^.* -> /, "").split(".").pop() + "()", 26), s: at, k: "entry", n: "entry point" });
    else if (s.kind === "call") steps.push({ t: clip((s.func || s.note).split(".").pop() + "()", 26), s: at, k: "fn", n: "calls" });
    else if (s.kind === "writer") steps.splice(1, 0, { t: clip(s.note.replace("written by ", ""), 26), s: at, k: "site", n: "stores the data" });
    else steps.push({ t: clip((s.code || s.note).trim(), 34), s: at, k: "hot", n: f.classification?.id || "" });
    if (s.kind === "writer") steps[1].i = i; else if (steps.length > had) steps[steps.length - 1].i = i;
  }
  const out = A?.outside.find((o) => o.uses.some((u) => u.file === f.file && u.line === f.line));
  if (out) steps.push({ t: clip(out.name, 26), s: KIND_LABEL[out.kind] || out.kind, k: "out", q: 1 });
  let list = steps; if (steps.length > 9) list = [...steps.slice(0, 4), { t: `${steps.length - 8} more calls`, s: "", k: "fn" }, ...steps.slice(-4)];
  const nodes = list.map((s, i) => ({ ...s, x: i * 3.1, y: i * 1.5, w: 1.5 }));
  let h = ""; for (let i = 1; i < nodes.length; i++) h += flowLink(nodes[i - 1], nodes[i], T, list[i].k === "out" ? T.link : T.red);
  h += nodes.map((n, i) => { const hh = n.k === "hot" ? 0.8 : 0.45;
    return `<g ${n.i !== undefined ? `class="hit" data-step="${n.i}"` : ""}>${n.k === "actor" ? person(n.x, n.y, T.actor) : prism(n.x, n.y, 1.5, 1.5, hh, T[n.k])}${n.q ? mark(n.x, n.y, hh, "?", T.out[3]) : ""}${n.k === "hot" ? mark(n.x, n.y, hh, "!", T.red) : ""}
      ${n.n ? label(n.x, n.y, -34 - hh * 22, n.n, "", T, 10.5) : ""}${label(n.x, n.y, 40, n.t, n.s, T, 12)}</g>`; }).join("");
  const xs = nodes.map((n) => ISO(n.x, n.y)), a = Math.min(...xs.map((p) => p[0])) - 125, b = Math.min(...xs.map((p) => p[1])) - 85;
  const w = Math.max(...xs.map((p) => p[0])) + 125 - a, hgt = Math.max(...xs.map((p) => p[1])) + 72 - b;
  return { svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${a} ${b} ${w} ${hgt}" width="${w}" height="${hgt}" font-family="Helvetica, Arial, sans-serif">${theme === "light" ? `<rect x="${a}" y="${b}" width="${w}" height="${hgt}" fill="#fff"/>` : ""}${h}</svg>`, w, h: hgt };
}
function flowLink(a, b, T, col) {
  const p = [[a.x + 0.85, a.y], [b.x, a.y], [b.x, b.y - 0.85]], [ex, ey] = p[2], k = 0.26;
  const tri = [ISO(ex, ey), ISO(ex - k * 0.55, ey - k), ISO(ex + k * 0.55, ey - k)];
  return `<polyline points="${pts(p.map(([x, y]) => ISO(x, y)))}" fill="none" stroke="${col}" stroke-width="2.6" stroke-linejoin="round" class="flow"/><polygon points="${pts(tri)}" fill="${col}"/>`;
}
async function flowPng(f) {                    // for the Word report: drawn here, so the server needs no graphics library
  const { svg, w, h } = flowSvg(f, "light"), img = new Image(), k = Math.min(2, 2400 / w);
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg); await img.decode();
  const c = document.createElement("canvas"); c.width = w * k; c.height = h * k; c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
  return c.toDataURL("image/png").split(",")[1];
}

// ---- view: pan, zoom, and going in and out of a component
const arch = { live: null, busy: "", comp: null, k: 1, x: 0, y: 0, box: [0, 0, 1, 1], drag: null, moved: false, focus: false };
function archArea() {
  const open = $("#right").classList.contains("open"), scan = $("#scan").classList.contains("on");
  return { l: 358, t: 64, w: Math.max(200, innerWidth - 358 - (open ? 468 : scan ? $("#scan").offsetWidth + 28 : 14)), h: innerHeight - 110 };
}
function archFit() {
  const a = archArea(), [x, y, w, h] = arch.box; arch.k = arch.fit = Math.min(a.w / w, a.h / h, 1.5);
  arch.x = a.l + a.w / 2 - (x + w / 2) * arch.k; arch.y = a.t + a.h / 2 - (y + h / 2) * arch.k; archMove();
}
function archMove() { $("#archg")?.setAttribute("transform", `translate(${arch.x},${arch.y}) scale(${arch.k})`); }
function archRender(fit = true) {
  const A = DATA.architecture; if (!A) return;
  const F = archFocus();
  const hot = F ? (F.bad ? F.fns : new Set()) : new Set(A.functions.filter((x) => x.findings.length).map((x) => x.id));
  const [h, box, more] = arch.comp ? sceneComp(A, arch.comp, THEMES.dark, hot, F) : sceneTop(A, THEMES.dark, F);
  arch.box = box;
  $("#archsvg").innerHTML = `<g id="archg">${h}</g>`;
  $("#archcrumb").innerHTML = arch.comp ? `<a id="archup">&larr; ${esc(A.name)}</a> / <b>${esc(A.components.find((c) => c.id === arch.comp).name)}</b>${more ? ` &middot; ${more} more functions not drawn` : ""}`
    : `<b>${esc(A.name)}</b> &middot; double-click or zoom into a component to see its calls`;
  if (F) {
    $("#archcrumb").innerHTML = (arch.comp ? $("#archcrumb").innerHTML : `<b>${esc(A.name)}</b>`) + ` &middot; showing ${esc(F.name)} &middot; <a id="archall">show all</a>`;
    $("#archall").onclick = () => { arch.focus = false; archRender(false); };
  }
  if ($("#archup")) $("#archup").onclick = () => archOpen(null);
  if (fit) archFit(); else archMove();
}
function archLive(live, file) {                  // during the scan: the component being read, and the points found so far
  const A = DATA?.architecture; if (!A || mode !== "arch" || arch.comp) { arch.live = live; return; }
  const comp = (f) => A.components.find((c) => c.files.includes(f))?.id || "", changed = JSON.stringify(live) !== JSON.stringify(arch.live) || comp(file) !== comp(arch.busy);
  arch.live = live; arch.busy = file || ""; if (changed) archRender(false);
}
function archOpen(id) { arch.comp = id; archRender(); }
function archWheel(e) {
  e.preventDefault(); const f = Math.exp(-e.deltaY * 0.0016), k = Math.min(6, Math.max(0.08, arch.k * f));
  arch.x = e.clientX - (e.clientX - arch.x) * (k / arch.k); arch.y = e.clientY - (e.clientY - arch.y) * (k / arch.k); arch.k = k; archMove();
  if (!arch.comp && k > Math.max(1.9, arch.fit * 2.4) && e.deltaY < 0) {
    const g = document.elementFromPoint(e.clientX, e.clientY)?.closest?.('.hit[data-a="comp"]'); if (g) archOpen(g.dataset.id);
  } else if (arch.comp && k < arch.fit * 0.55 && e.deltaY > 0) archOpen(null);
}
function archDetail(kind, id) {
  const A = DATA.architecture, D = $("#detail"), comp = (c) => A.components.find((x) => x.id === c);
  const fl = (ids) => ids.map((i) => DATA.findings.find((f) => f.id === i)).filter(Boolean).map((f) => `<div class="item" data-find="${f.id}"><div class="t"><span class="chip r">${esc(f.classification?.id)}</span><span class="name">${esc(f.classification?.name)}</span></div><div class="s">${esc(f.file)}:${f.line}</div></div>`).join("");
  const el = (es) => es.map((e) => `<div class="item" data-ent="${e.id}">${entryRow(e)}</div>`).join("");
  let h = "";
  if (kind === "comp") {
    const c = comp(id), es = A.entry_points.filter((e) => e.component === id);
    h = `<div style="margin-top:4px"><span class="chip v">component</span></div><h2>${esc(c.name)}</h2><div class="loc">${c.files.length} files, ${c.functions} functions, ${esc(c.langs.join(", "))}</div>
      <button class="btn" id="arch-in">See its calls &rarr;</button>${c.findings.length ? `<h3>Findings (${c.findings.length})</h3>${fl(c.findings)}` : ""}
      ${es.length ? `<h3>Entry points (${es.length})</h3>${el(es)}` : ""}<h3>Files</h3>${c.files.map((f) => `<div class="cond">${esc(f)}</div>`).join("")}`;
  } else if (kind === "out") {
    const o = A.outside.find((x) => x.id === id);
    h = `<div style="margin-top:4px"><span class="chip v">outside the analysed code</span></div><h2>${esc(o.name)}</h2><div class="loc">${esc(KIND_LABEL[o.kind] || o.kind)}</div>
      <div class="ev">${o.named ? "The code gives this name" : "The code does not say what it is, only how it is reached"}. What happens inside is not known: only the lines below use it.</div>
      ${o.config.length ? `<h3>Configured by</h3>${o.config.map((x) => `<div class="cond">${esc(x)}</div>`).join("")}` : ""}
      <h3>Where the code uses it (${o.uses.length})</h3>${o.uses.map((u) => `<div class="cond"><small>${esc(u.file)}:${u.line}</small>${esc(u.code)}</div>`).join("")}`;
  } else if (kind === "fn") {
    const f = A.functions.find((x) => x.id === id), nm = (i) => A.functions.find((x) => x.id === i), li = (x) => `<div class="cond" data-fn="${x.id}" style="cursor:pointer"><small>${esc(x.file)}:${x.line}</small>${esc(x.name)}</div>`;
    const to = A.calls.filter((c) => c.from === id).map((c) => nm(c.to)), from = A.calls.filter((c) => c.to === id).map((c) => nm(c.from)), e = A.entry_points.find((x) => x.id === f.entry);
    h = `<div style="margin-top:4px"><span class="chip v">function</span></div><h2>${esc(f.name)}</h2><div class="loc">${esc(f.file)}:${f.line}</div>
      ${e ? `<h3>Entry point</h3>${el([e])}` : ""}${f.findings.length ? `<h3>Findings on its paths</h3>${fl(f.findings)}` : ""}
      <h3>Sensitive points checked here</h3><div class="cond">${f.sites}</div>${from.length ? `<h3>Called by</h3>${from.map(li).join("")}` : ""}${to.length ? `<h3>Calls</h3>${to.map(li).join("")}` : ""}`;
  } else if (kind === "entry") {
    const e = A.entry_points.find((x) => x.id === id), [t, c] = PROT[e.protection];
    h = `<div style="display:flex;gap:6px;margin-top:4px"><span class="chip v">${esc(EKIND[e.kind])}</span><span class="chip ${c}">${t}</span></div><h2>${esc(`${e.method} ${e.path}`.trim() || e.name)}</h2><div class="loc">${esc(e.file)}:${e.line}</div>
      <h3>Protection</h3><div class="ev">${e.protection === "protected" ? `BEL sees a check: ${esc(e.protected_by)}. Being there is not a proof that it is enough: missing or inconsistent checks are reported as findings.`
        : e.protection === "verify" ? esc(e.protected_by) + ". Check by hand that it covers this one." : e.protection === "local" ? esc(e.protected_by)
        : "No check seen in this code. A proxy, a gateway or a network rule in front of it would not be visible here."}</div>
      <h3>Input</h3>${e.params.length ? e.params.map((p) => `<div class="cond">${esc(p)}</div>`).join("") : '<div class="cond">no declared parameter (it may read the request directly)</div>'}
      <h3>What it reaches</h3><div class="cond">${A.scanned ? `${e.sites} sensitive points` : "known after the scan"}</div>${e.findings.length ? `<h3>Findings (${e.findings.length})</h3>${fl(e.findings)}` : ""}
      <button class="btn" id="arch-show">Show it on the map &rarr;</button>`;
  } else {
    const a = A.actors.find((x) => x.id === id), k = { "a:user": "http", "a:agent": "tool", "a:shell": "command", "a:queue": "message", "a:caller": "function" }[id], es = A.entry_points.filter((e) => e.kind === k);
    h = `<div style="margin-top:4px"><span class="chip g">comes in from outside</span></div><h2>${esc(a.name)}</h2><div class="loc">${esc(a.note)}</div><h3>Entry points (${es.length})</h3>${el(es)}`;
  }
  D.innerHTML = h; D.scrollTop = 0; $("#right").classList.add("open"); ring.visible = false;
  D.querySelectorAll("[data-find]").forEach((x) => (x.onclick = () => { const id = +x.dataset.find; select("finding", id, true); }));
  D.querySelectorAll("[data-ent]").forEach((x) => (x.onclick = () => archDetail("entry", x.dataset.ent)));
  D.querySelectorAll("[data-fn]").forEach((x) => (x.onclick = () => archDetail("fn", x.dataset.fn)));
  if ($("#arch-in")) $("#arch-in").onclick = () => archOpen(id);
  if ($("#arch-show")) $("#arch-show").onclick = () => { const e = A.entry_points.find((x) => x.id === id); setMode("arch"); archOpen(e.component); };
}
function entryRow(e) {
  const [t, c] = PROT[e.protection];
  return `<div class="t"><span class="chip ${c}">${t}</span><span class="name">${esc(clip(`${e.method} ${e.path}`.trim() || e.name, 40))}</span></div>
    <div class="s">${esc(EKIND[e.kind])} &middot; ${esc(e.file)}:${e.line} ${DATA.architecture.scanned ? ` &middot; reaches ${e.sites}` : ""}${e.findings.length ? ` &middot; <span style="color:var(--red)">${e.findings.length} findings</span>` : ""}</div>`;
}
const entF = { prot: "all", reach: false };
function renderEntries() {
  const E = DATA.architecture?.entry_points || [], n = (p) => E.filter((e) => p === "all" || e.protection === p).length;
  const arr = E.filter((e) => (entF.prot === "all" || e.protection === entF.prot) && (!entF.reach || e.sites))
    .sort((a, b) => ["none", "verify", "protected", "local"].indexOf(a.protection) - ["none", "verify", "protected", "local"].indexOf(b.protection) || b.findings.length - a.findings.length || b.sites - a.sites);
  const btn = (p, t) => `<span class="fbtn ${entF.prot === p ? "on" : ""}" data-p="${p}">${t} ${n(p)}</span>`;
  $("#list").innerHTML = `<div class="fbar">${btn("all", "All")}${btn("none", "No check seen")}${btn("verify", "To verify")}${btn("protected", "Check seen")}${btn("local", "Local")}
      <span class="fbtn ${entF.reach ? "on" : ""}" data-r="1">Reaches a sensitive point</span></div>
    ${arr.map((e) => `<div class="item ${selected?.kind === "entry" && selected.id === e.id ? "sel" : ""}" data-ent="${e.id}">${entryRow(e)}</div>`).join("") || '<div class="empty">No entry point here.</div>'}
    <div class="empty">"No check seen" is about this code only: a proxy or a gateway in front of it is not visible here.</div>`;
  $("#list").querySelectorAll("[data-p]").forEach((x) => (x.onclick = () => { entF.prot = x.dataset.p; renderEntries(); }));
  $("#list").querySelector("[data-r]").onclick = () => { entF.reach = !entF.reach; renderEntries(); };
  $("#list").querySelectorAll("[data-ent]").forEach((x) => (x.onclick = () => { selected = { kind: "entry", id: x.dataset.ent }; renderEntries(); archDetail("entry", x.dataset.ent); }));
}
{
  const S = $("#archsvg");
  S.addEventListener("wheel", archWheel, { passive: false });
  S.addEventListener("pointerdown", (e) => { arch.drag = [e.clientX - arch.x, e.clientY - arch.y, e.clientX, e.clientY]; arch.moved = false; });
  addEventListener("pointermove", (e) => { if (!arch.drag) return; if (Math.hypot(e.clientX - arch.drag[2], e.clientY - arch.drag[3]) > 4) arch.moved = true; if (arch.moved) { arch.x = e.clientX - arch.drag[0]; arch.y = e.clientY - arch.drag[1]; archMove(); } });
  addEventListener("pointerup", () => (arch.drag = null));
  S.addEventListener("click", (e) => { if (arch.moved) return; const g = e.target.closest(".hit"); if (g && !(phase === "scanning")) { selected = null; if (arch.focus) { arch.focus = false; archRender(false); } archDetail(g.dataset.a, g.dataset.id); } });
  S.addEventListener("pointerover", (e) => {         // the links of the box under the pointer stand out
    const g = e.target.closest?.(".hit"), id = g?.dataset.id; if (arch.drag) return;
    S.classList.toggle("focus", !!g);
    S.querySelectorAll(".lk").forEach((l) => l.classList.toggle("on", !!g && (l.dataset.f === id || l.dataset.t === id)));
  });
  new MutationObserver(() => { if (mode === "arch" && Math.abs(arch.k - arch.fit) < 1e-9) archFit(); }).observe($("#right"), { attributes: true, attributeFilter: ["class"] });
  S.addEventListener("dblclick", (e) => { const g = e.target.closest('.hit[data-a="comp"]'); if (g) archOpen(g.dataset.id); });
}
