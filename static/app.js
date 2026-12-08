// ArchLab: интерфейс. Вся логика решений - на сервере (archlab/*.py); здесь только ввод и отображение.
"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
let META = null, VIEW = null, SEL = null, CONNECT_FROM = null, PALETTE_SEL = null;

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) };
  const r = await fetch(path, opt);
  const ct = r.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) { const e = new Error(data.error || r.statusText); e.data = data; throw e; }
  return data;
}
function msg(text, ok = true) {
  const m = $("#msg"); m.textContent = text; m.className = "msg " + (ok ? "ok" : "err");
  clearTimeout(msg.t); msg.t = setTimeout(() => m.classList.add("hidden"), ok ? 3500 : 9000);
}
async function act(action, body) {
  try {
    VIEW = await api(`/api/projects/${encodeURIComponent(VIEW.project.id)}/${action}`, body || {});
    renderAll();
    return VIEW;
  } catch (e) { msg("Ошибка: " + e.message, false); throw e; }
}
function pid() { return VIEW && VIEW.project.id; }

// ---------- вкладки ----------
document.querySelectorAll("#tabs button").forEach((b) => b.onclick = () => showTab(b.dataset.tab));
function showTab(t) {
  if (t !== "projects" && !VIEW) { msg("Сначала откройте или создайте проект", false); return; }
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
  document.querySelectorAll(".tab").forEach((s) => s.classList.toggle("hidden", s.id !== "tab-" + t));
  if (t === "card") loadCard();
  window.scrollTo(0,0);
  window.updateDefense?.();
}

// ---------- проекты ----------
async function loadProjects() {
  const d = await api("/api/projects");
  $("#projlist").innerHTML = "<tr><th>id</th><th>Название</th><th>Версия</th><th>Сохранён</th><th></th></tr>" +
    d.projects.map((p) => `<tr><td>${esc(p.id)}</td><td>${esc(p.name)}</td><td>${esc(p.version)}</td><td>${esc(p.saved_at || "")}</td>
      <td><button data-open="${esc(p.id)}">Открыть</button> <button data-copy="${esc(p.id)}">Копия</button></td></tr>`).join("");
  $("#examples").innerHTML = d.examples.map((e) => `<button data-ex="${esc(e.file)}">${esc(e.name)}</button> `).join("");
  document.querySelectorAll("[data-open]").forEach((b) => b.onclick = () => openProject(b.dataset.open));
  document.querySelectorAll("[data-copy]").forEach((b) => b.onclick = async () => {
    VIEW = await api(`/api/projects/${encodeURIComponent(b.dataset.copy)}/copy`, {}); renderAll(); loadProjects(); msg("Создана копия " + VIEW.project.id);
  });
  document.querySelectorAll("[data-ex]").forEach((b) => b.onclick = async () => {
    VIEW = await api("/api/projects", { example: b.dataset.ex }); renderAll(); loadProjects(); showTab("input"); msg("Открыт пример " + VIEW.project.name);
  });
}
async function openProject(id) { VIEW = await api("/api/projects/" + encodeURIComponent(id)); renderAll(); showTab("input"); }
$("#btn-new").onclick = async () => {
  VIEW = await api("/api/projects", { name: $("#newname").value || "Новый проект" }); renderAll(); loadProjects(); showTab("input");
};
$("#btn-import").onclick = async () => {
  const f = $("#importfile").files[0]; if (!f) return msg("Выберите файл", false);
  const text = await f.text();
  try { VIEW = await api("/api/import", text); renderAll(); loadProjects(); $("#importres").innerHTML = `<p class="lvl-warning">Импортирован проект ${esc(VIEW.project.id)}</p>`; }
  catch (e) {
    const iss = (e.data && e.data.issues) || [];
    $("#importres").innerHTML = `<p class="lvl-error">${esc(e.message)}</p>` + table(["Где", "Поле", "Код", "Сообщение"], iss.map((i) => [i.where, i.field, i.code, i.message]));
  }
};

function table(head, rows) {
  return "<table><tr>" + head.map((h) => `<th>${esc(h)}</th>`).join("") + "</tr>" + rows.map((r) => "<tr>" + r.map((c) => `<td>${c && c.html ? c.html : esc(c)}</td>`).join("") + "</tr>").join("") + "</table>";
}
const H = (html) => ({ html });

// ---------- отрисовка всего ----------
function renderAll() {
  if (!VIEW) return;
  const p = VIEW.project;
  $("#projinfo").innerHTML = `<b>${esc(p.name)}</b> (${esc(p.id)}, версия ${p.version}) · статус: <b>${esc(VIEW.status)}</b>` + (VIEW.stale ? " · <b>результат устарел</b>" : "");
  renderStart(); renderAssets(); renderQuestions(); renderEditor(); renderProposal(); renderChecks(); window.updateDefense?.();
}

// ---------- ввод ----------
function qById(id) { return VIEW.questionnaire.questions.find((q) => q.id === id); }
function renderStart() {
  const p = VIEW.project, ans = (id) => (qById(id) || {}).answer;
  const req = p.meta && p.meta.request_input;
  $("#requestSummary").innerHTML = req ? `<details open><summary>Исходный запрос и распознанные требования</summary><p>${esc(req.text)}</p><p class="hint">Ответы извлечены автоматически; проверьте их. Нераспознанные требования уточните вручную.</p>${table(["Вопрос", "Текущий ответ"], req.recognized.map(id=>[qById(id)?.text || id, ans(id) ?? "неактивен"]))}</details>` : "";
  const users = qById("users").options.map((o) => `<label><input type="checkbox" class="su" value="${o.value}" ${(ans("users") || []).includes(o.value) ? "checked" : ""}> ${esc(o.label)}</label>`).join(" ");
  const cats = qById("data_categories").options.map((o) => `<label><input type="checkbox" class="sc" value="${o.value}" ${(ans("data_categories") || []).includes(o.value) ? "checked" : ""}> ${esc(o.label)}</label>`).join(" ");
  const pl = qById("placement").options.map((o) => `<option value="${o.value}" ${ans("placement") === o.value ? "selected" : ""}>${esc(o.label)}</option>`).join("");
  $("#startform").innerHTML = `
    <label>Назначение ресурса</label><br><textarea id="s-purpose" rows="2" style="width:100%">${esc(p.purpose)}</textarea>
    <label>Владелец проекта</label> <input id="s-owner" value="${esc(p.owner || "")}" style="width:60%"><br>
    <p>Пользователи: ${users}</p>
    <p>Размещение: <select id="s-place"><option value="">-</option>${pl}<option value="unknown" ${ans("placement") === "не знаю" ? "selected" : ""}>не знаю</option></select>
    Доступ из интернета: <select id="s-web"><option value="">-</option><option value="true" ${ans("public_web") === true ? "selected" : ""}>да</option><option value="false" ${ans("public_web") === false ? "selected" : ""}>нет</option></select></p>
    <p>Данные: ${cats}</p><button class="primary" id="btn-start">Сохранить стартовые сведения</button>
    <span class="hint">Можно заполнить частично: недостающее попадёт в неизвестные.</span>`;
  $("#btn-start").onclick = () => {
    const f = { purpose: $("#s-purpose").value.trim(), owner: $("#s-owner").value.trim() };
    const u = [...document.querySelectorAll(".su:checked")].map((x) => x.value); if (u.length) f.users = u;
    const c = [...document.querySelectorAll(".sc:checked")].map((x) => x.value); if (c.length) f.data_categories = c;
    if ($("#s-place").value) f.placement = $("#s-place").value;
    if ($("#s-web").value) f.public_web = $("#s-web").value === "true";
    if (!f.purpose) delete f.purpose;
    act("start", f).then(() => msg("Стартовые сведения сохранены"));
  };
}
function renderAssets() {
  const A = VIEW.project.assets, cl = META.category_labels;
  const opts = (v) => META.categories.map((c) => `<option value="${c}" ${c === v ? "selected" : ""}>${esc(cl[c])}</option>`).join("");
  const row = (a, i) => `<tr data-i="${i}"><td><input class="a-name" value="${esc(a.name)}"></td><td><select class="a-cat">${opts(a.category)}</select></td>
    <td><input class="a-owner" value="${esc(a.owner || "")}"></td><td>${["C", "I", "A"].map((x) => `<label><input type="checkbox" class="a-p" value="${x}" ${(a.properties || []).includes(x) ? "checked" : ""}>${x}</label>`).join("")}</td>
    <td><input class="a-storage" value="${esc(a.storage || "")}"></td><td><input class="a-readers" value="${esc(a.readers || "")}"></td>
    <td><input class="a-ret" value="${esc(a.retention || "")}" size="8"></td><td><input class="a-imp" value="${esc(a.impact || "")}"></td><td>${esc(a.id || "")}</td></tr>`;
  $("#assets").innerHTML = `<table id="atable"><tr><th>Актив</th><th>Категория</th><th>Владелец</th><th>К/Ц/Д</th><th>Хранение</th><th>Читатели</th><th>Срок</th><th>Последствие</th><th>id</th></tr>
    ${A.map(row).join("")}${row({ name: "", category: "pd", properties: [] }, -1)}</table>
    <button id="btn-assets">Сохранить активы</button> <span class="hint">Пустые поля сохраняются как «неизвестно», а не как безопасное значение. Последняя строка - новый актив.</span>`;
  $("#btn-assets").onclick = () => {
    const rows = [...document.querySelectorAll("#atable tr[data-i]")].map((tr) => ({
      id: (VIEW.project.assets[+tr.dataset.i] || {}).id, name: tr.querySelector(".a-name").value.trim(), category: tr.querySelector(".a-cat").value,
      owner: tr.querySelector(".a-owner").value.trim(), properties: [...tr.querySelectorAll(".a-p:checked")].map((x) => x.value),
      storage: tr.querySelector(".a-storage").value.trim(), readers: tr.querySelector(".a-readers").value.trim(),
      retention: tr.querySelector(".a-ret").value.trim(), impact: tr.querySelector(".a-imp").value.trim() })).filter((a) => a.name);
    act("assets", { assets: rows }).then(() => msg("Активы сохранены"));
  };
}
function answerInput(q) {
  const cur = q.answer;
  if (q.type === "bool") return `<select data-q="${q.id}"><option value="">-</option><option value="true" ${cur === true ? "selected" : ""}>да</option><option value="false" ${cur === false ? "selected" : ""}>нет</option></select>`;
  if (q.type === "choice") return `<select data-q="${q.id}"><option value="">-</option>${q.options.map((o) => `<option value="${o.value}" ${cur === o.value ? "selected" : ""}>${esc(o.label)}</option>`).join("")}</select>`;
  if (q.type === "multi") return q.options.map((o) => `<label><input type="checkbox" data-qm="${q.id}" value="${o.value}" ${Array.isArray(cur) && cur.includes(o.value) ? "checked" : ""}> ${esc(o.label)}</label>`).join(" ");
  if (q.type === "number") return `<input type="number" min="0" data-q="${q.id}" value="${typeof cur === "number" ? cur : ""}">`;
  return `<input data-q="${q.id}" value="${typeof cur === "string" && cur !== "не знаю" ? esc(cur) : ""}" style="width:70%">`;
}
function renderQuestions() {
  const qv = VIEW.questionnaire, vis = qv.questions.filter((q) => q.state !== "hidden" && q.state !== "inactive");
  const done = vis.filter((q) => q.state === "answered" || q.state === "unknown").length;
  $("#qprogress").textContent = `отвечено ${done} из ${vis.length} применимых (всего вопросов ${qv.questions.length})`;
  const ordered = [...vis.filter((q) => q.id === qv.next), ...vis.filter((q) => q.id !== qv.next)];
  $("#questions").innerHTML = ordered.map((q) => `<div class="q ${q.id === qv.next ? "next" : q.state}" data-state="${esc(q.state)}">
      <b>${esc(q.text)}</b>${q.critical ? '<span class="badge crit">критичный</span>' : ""}${q.state === "unknown" ? '<span class="badge">не знаю</span>' : ""}
      <div>${answerInput(q)} <button data-save="${q.id}">Ответить</button> ${q.allow_unknown ? `<button data-unk="${q.id}">Не знаю</button>` : ""}</div>
      <div class="meta">${esc(q.appears_because)} · зачем: ${esc(q.why)} · влияет на: ${esc(q.affects.join(", "))} · id: ${q.id}</div></div>`).join("") +
    (qv.questions.some((q) => q.state === "inactive") ? "<p class='hint'>Неактивные ответы (ветка стала неприменимой): " +
      esc(qv.questions.filter((q) => q.state === "inactive").map((q) => q.id).join(", ")) + "</p>" : "");
  document.querySelectorAll("[data-save]").forEach((b) => b.onclick = () => {
    const id = b.dataset.save, q = qById(id); let v;
    if (q.type === "multi") v = [...document.querySelectorAll(`[data-qm="${id}"]:checked`)].map((x) => x.value);
    else { const el = document.querySelector(`[data-q="${id}"]`); v = el.value;
      if (q.type === "bool") { if (v === "") return msg("Выберите да или нет", false); v = v === "true"; }
      if (q.type === "number") v = v === "" ? null : Number(v); }
    act("answer", { qid: id, value: v }).then(() => msg("Ответ сохранён, ветки и решения пересчитаны"));
  });
  document.querySelectorAll("[data-unk]").forEach((b) => b.onclick = () => act("answer", { qid: b.dataset.unk, unknown: true }).then(() => msg("Записано «не знаю»")));
  $("#tasks").innerHTML = qv.tasks.length ? table(["Задача", "Что выяснить", "У кого", "Заблокировано"], qv.tasks.map((t) => [t.id, t.what, t.whom, t.blocked_decisions.join(", ")])) : "<p class='hint'>Нет</p>";
  $("#anslog").innerHTML = table(["#", "Вопрос", "Событие", "Было", "Стало", "Причина"], qv.log.slice().reverse().map((e) => [e.seq, e.qid, e.event === "answer" ? "ответ" : "отключён", JSON.stringify(e.old), JSON.stringify(e.new), e.reason]));
}

// ---------- конструктор ----------
const NW = 150, NH = 44, LSTYLE = { network: ["#1f3a5f", ""], admin: ["#9b2c2c", "8 4"], logs: ["#6b6b6b", "2 4"], backup: ["#2f6f3e", "10 3 2 3"] };
function edVersion() { return $("#edver").value; }
function edArch() { return VIEW.project.versions[edVersion()] || { nodes: [], links: [], permissions: [] }; }
function layersOn() { return [...document.querySelectorAll(".layer:checked")].map((x) => x.value); }
document.querySelectorAll(".layer").forEach((c) => c.onchange = () => drawCanvas());
$("#edver").onchange = () => { SEL = null; renderEditor(); };
function zoneAt(x, y) {
  for (const z of META.zones) if (x >= META.zone_x[z] && x < META.zone_x[z] + META.zone_w[z]) {
    let sub = null; if (z === "internal") for (const [s, [a, b]] of Object.entries(META.subzone_y)) if (y >= a && y < b) sub = s;
    return [z, sub || (z === "internal" ? "app" : null)];
  } return [null, null];
}
function renderEditor() {
  if (!VIEW) return;
  $("#palette").innerHTML = "<h3>Палитра каталога</h3>" + META.catalog.map((c) => `<div class="item" draggable="true" data-type="${c.type}" title="${esc(c.function)}">${esc(c.name)}</div>`).join("");
  document.querySelectorAll(".palette .item").forEach((it) => {
    it.ondragstart = (e) => e.dataTransfer.setData("text/plain", it.dataset.type);
    it.onclick = () => { PALETTE_SEL = it.dataset.type; SEL = null; showProps(); };
  });
  drawCanvas(); showProps();
  const an = VIEW.analysis[edVersion()];
  $("#ednotes").innerHTML = an ? findingsTable(an.findings) : "<p class='hint'>Версия пуста</p>";
}
function svgEl(tag, attrs, parent) { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
function drawCanvas() {
  const svg = $("#canvas"), [W, Hh] = META.canvas, arch = edArch(), L = layersOn();
  svg.innerHTML = ""; svg.setAttribute("viewBox", `0 0 ${W} ${Hh}`); svg.style.width = "100%"; svg.style.minWidth = "1100px"; window.applyZoom?.();
  const defs = svgEl("defs", {}, svg);
  const labelPositions = [];
  for (const [k, [col]] of Object.entries(LSTYLE)) { const m = svgEl("marker", { id: "m-" + k, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto" }, defs); svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: col }, m); }
  for (const z of META.zones) {
    svgEl("rect", { x: META.zone_x[z] + 2, y: 2, width: META.zone_w[z] - 4, height: Hh - 4, fill: z.startsWith("perimeter") ? "#fffaf0" : "#f7f9fc", stroke: "#9aa5b1", "stroke-dasharray": z.startsWith("perimeter") ? "6 4" : "" }, svg);
    const t = svgEl("text", { x: META.zone_x[z] + META.zone_w[z] / 2, y: 22, "text-anchor": "middle", "font-size": 14, "font-weight": "bold" }, svg); t.textContent = META.zone_labels[z];
    const s = svgEl("text", { x: META.zone_x[z] + META.zone_w[z] / 2, y: 37, "text-anchor": "middle", "font-size": 10, fill: "#52606d" }, svg); s.textContent = z.startsWith("perimeter") ? "рубеж контроля" : "область размещения";
  }
  for (const [s, [a, b]] of Object.entries(META.subzone_y)) {
    svgEl("rect", { x: META.zone_x.internal + 8, y: a + 6, width: META.zone_w.internal - 16, height: b - a - 10, fill: "none", stroke: "#c3cad3", "stroke-dasharray": "3 3" }, svg);
    const t = svgEl("text", { x: META.zone_x.internal + 14, y: a + 20, "font-size": 10, fill: "#52606d" }, svg); t.textContent = "подзона: " + ({ app: "приложения", data: "данные", mgmt: "управление" })[s];
  }
  const N = Object.fromEntries(arch.nodes.map((n) => [n.id, n]));
  for (const l of arch.links) {
    if (!L.includes(l.layer) || !N[l.src] || !N[l.dst]) continue;
    const a = N[l.src], b = N[l.dst], [col, dash] = LSTYLE[l.layer];
    const p1 = edge(a, b), p2 = edge(b, a);
    const ln = svgEl("line", { x1: p1[0], y1: p1[1], x2: p2[0], y2: p2[1], stroke: col, "stroke-width": 2, "stroke-dasharray": l.protocol === "SPAN" ? "1 3" : dash, "marker-end": `url(#m-${l.layer})`, class: "link" + (SEL && SEL.kind === "link" && SEL.id === l.id ? " sel" : "") }, svg);
    ln.onclick = (e) => { e.stopPropagation(); SEL = { kind: "link", id: l.id }; PALETTE_SEL = null; drawCanvas(); showProps(); };
    const lx = (p1[0] + p2[0]) / 2; let ly = (p1[1] + p2[1]) / 2 - 3;
    while(labelPositions.some(([x,y])=>Math.abs(x-lx)<95 && Math.abs(y-ly)<13)) ly+=13; labelPositions.push([lx,ly]);
    const t = svgEl("text", { x: lx, y: ly, class: "edge-label", "text-anchor": "middle", "font-size": 9.5, fill: col }, svg);
    t.textContent = l.protocol === "SPAN" ? "копия трафика" : `${l.layer === "network" ? "" : l.layer.toUpperCase().slice(0, 3) + " "}${l.protocol} ${l.port}${l.tls === true ? (["SSH", "WireGuard"].includes(l.protocol) ? " шифр." : " TLS") : l.tls === false ? " без шифр." : " TLS?"}`;
  }
  for (const n of arch.nodes) {
    const g = svgEl("g", { class: "node" + (SEL && SEL.kind === "node" && SEL.id === n.id ? " sel" : ""), transform: `translate(${n.x},${n.y})` }, svg);
    svgEl("rect", { width: NW, height: NH, rx: 6, fill: n.assumption ? "#fff8e6" : "#ffffff", stroke: "#1f2933", "stroke-dasharray": n.assumption ? "5 3" : "" }, g);
    const t1 = svgEl("text", { x: NW / 2, y: 18, "text-anchor": "middle", "font-size": 11.5, "font-weight": "bold" }, g); t1.textContent = n.label.slice(0, 24);
    const t2 = svgEl("text", { x: NW / 2, y: 33, "text-anchor": "middle", "font-size": 9.5, fill: "#52606d" }, g); t2.textContent = n.id + (n.assumption ? " · допущение" : "");
    svgEl("title", {}, g).textContent = n.label + " · " + n.id;
    g.setAttribute("tabindex", "0"); g.setAttribute("role", "button"); g.setAttribute("aria-label", n.label);
    g.onkeydown = e => { if(e.key === "Enter" || e.key === " ") { e.preventDefault(); SEL={kind:"node",id:n.id}; PALETTE_SEL=null; showProps(); } };
    dragNode(g, n);
  }
  svg.ondragover = (e) => e.preventDefault();
  svg.ondrop = (e) => {
    e.preventDefault(); const type = e.dataTransfer.getData("text/plain"); const [x, y] = pt(e); const [zone, sub] = zoneAt(x, y);
    if (!type || !zone) return;
    act("edit", { version: edVersion(), op: { op: "add_node", type, zone, subzone: sub, x: Math.round(x - NW / 2), y: Math.round(y - NH / 2) } }).then((v) => noteResult(v));
  };
  // щелчок по пустому месту снимает выделение; щелчки по узлам и связям обрабатываются своими обработчиками
  svg.onclick = (e) => { if (e.target.closest(".node, .link")) return; CONNECT_FROM = null; if (SEL) { SEL = null; drawCanvas(); showProps(); } };
}
function pt(e) { const svg = $("#canvas"), p = svg.createSVGPoint(); p.x = e.clientX; p.y = e.clientY; const q = p.matrixTransform(svg.getScreenCTM().inverse()); return [q.x, q.y]; }
function edge(a, b) {
  const cx = a.x + NW / 2, cy = a.y + NH / 2, dx = b.x + NW / 2 - cx, dy = b.y + NH / 2 - cy;
  const s = Math.min(dx ? (NW / 2) / Math.abs(dx) : 1e9, dy ? (NH / 2) / Math.abs(dy) : 1e9); return [cx + dx * s, cy + dy * s];
}
function dragNode(g, n) {
  g.onmousedown = (e) => {
    e.stopPropagation(); const [sx, sy] = pt(e); let moved = false; const ox = n.x, oy = n.y;
    const mv = (ev) => { const [x, y] = pt(ev); if (Math.abs(x - sx) + Math.abs(y - sy) > 4) moved = true; n.x = ox + x - sx; n.y = oy + y - sy; g.setAttribute("transform", `translate(${n.x},${n.y})`); };
    const up = () => {
      document.removeEventListener("mousemove", mv); document.removeEventListener("mouseup", up);
      if (!moved) {
        if (CONNECT_FROM && CONNECT_FROM !== n.id) { linkForm(CONNECT_FROM, n.id); CONNECT_FROM = null; return; }
        SEL = { kind: "node", id: n.id }; PALETTE_SEL = null; drawCanvas(); showProps(); return;
      }
      const [zone, sub] = zoneAt(n.x + NW / 2, n.y + NH / 2);
      act("edit", { version: edVersion(), op: { op: "move_node", id: n.id, zone, subzone: sub, x: Math.round(n.x), y: Math.round(n.y) } }).then(noteResult);
    };
    document.addEventListener("mousemove", mv); document.addEventListener("mouseup", up);
  };
}
function noteResult(v) { const r = v && v.result; if (r && r.notes && r.notes.length) msg("Замечание: " + r.notes.join("; "), false); else if (r && r.result) msg(r.result); }
function catInfo(type) { const c = META.catalog.find((x) => x.type === type); return c ? `<p><b>${esc(c.name)}</b></p><p>${esc(c.function)}</p><p><b>Принцип:</b> ${esc(c.theory)}</p>
  <p><b>Ограничения:</b> ${esc(c.limitations)}</p><p><b>Когда нужен:</b> ${esc(c.needed_when)}</p><p><b>Размещение:</b> ${esc(c.zones.map((z) => META.zone_labels[z]).join(", "))}</p><p class="hint">Источник: ${esc(c.source)}</p>` : ""; }
function showProps() {
  const P = $("#props"), arch = edArch();
  if (PALETTE_SEL) {
    P.innerHTML = catInfo(PALETTE_SEL) + `<label>Добавить в область</label><select id="pz">${META.zones.map((z) => `<option value="${z}">${esc(META.zone_labels[z])}</option>`).join("")}</select>
      <select id="psz"><option value="app">подзона приложений</option><option value="data">подзона данных</option><option value="mgmt">подзона управления</option></select><button id="padd">Добавить</button>`;
    $("#padd").onclick = () => act("edit", { version: edVersion(), op: { op: "add_node", type: PALETTE_SEL, zone: $("#pz").value, subzone: $("#psz").value } }).then(noteResult);
    return;
  }
  if (!SEL) { P.innerHTML = "<p class='hint'>Выберите элемент палитры, узел или связь.</p>"; return; }
  if (SEL.kind === "node") {
    const n = arch.nodes.find((x) => x.id === SEL.id); if (!n) { SEL = null; return showProps(); }
    const dec = (VIEW.project.decisions || []).filter((d) => d.elements.includes(n.id));
    const notes = (VIEW.analysis[edVersion()] || { findings: [] }).findings.filter((f) => f.element === n.id);
    P.innerHTML = `<h3>Узел ${esc(n.id)}</h3><label>Подпись (id не меняется)</label><input id="nlabel" value="${esc(n.label)}"><button id="nsave">Сохранить подпись</button>
      <p>Зона: <b>${esc(META.zone_labels[n.zone])}</b>${n.subzone ? " / " + esc(n.subzone) : ""}; основание: ${esc(n.basis || "")}</p>
      ${notes.length ? "<p class='lvl-error'>" + notes.map((f) => esc(f.message)).join("<br>") + "</p>" : ""}
      <button id="nconn">Соединить с...</button> <button id="ndel">Удалить узел и его связи</button>
      ${dec.length ? "<h3>Решения генератора</h3>" + dec.map((d) => `<p><b>${esc(d.id)}</b> ${esc(d.title)}: ${esc(d.effect)}</p>`).join("") : ""}
      <h3>Справка</h3>${catInfo(n.type)}`;
    $("#nsave").onclick = () => act("edit", { version: edVersion(), op: { op: "update_node", id: n.id, label: $("#nlabel").value } }).then(noteResult);
    $("#ndel").onclick = () => act("edit", { version: edVersion(), op: { op: "remove_node", id: n.id } }).then((v) => { SEL = null; noteResult(v); });
    $("#nconn").onclick = () => { CONNECT_FROM = n.id; msg("Щёлкните узел-получатель для новой связи от " + n.id); };
  } else {
    const l = arch.links.find((x) => x.id === SEL.id); if (!l) { SEL = null; return showProps(); }
    const dec = (VIEW.project.decisions || []).filter((d) => d.elements.includes(l.id));
    P.innerHTML = `<h3>Связь</h3><p><b>${esc(l.id)}</b></p>${table(["Поле", "Значение"], [["Инициатор", l.initiator], ["Получатель", l.dst], ["Канал", `${l.protocol} ${l.transport}/${l.port}`],
      ["Назначение", l.purpose], ["Данные", l.data.join(", ")], ["TLS", String(l.tls)], ["TLS завершается", l.tls_termination || "-"], ["Слой", l.layer], ["Основание", l.basis || "НЕТ"]])}
      <label>Основание</label><input id="lbasis" value="${esc(l.basis || "")}"><label>TLS</label><select id="ltls"><option value="true">да</option><option value="false">нет</option><option value="null">неизвестно</option></select>
      <button id="lsave">Сохранить</button> <button id="ldel">Удалить связь</button>
      ${dec.map((d) => `<p><b>${esc(d.id)}</b>: ${esc(d.effect)} <i>Проверка:</i> ${esc(d.check)} <i>Ограничение:</i> ${esc(d.limitation)}</p>`).join("")}`;
    $("#ltls").value = String(l.tls);
    $("#lsave").onclick = () => act("edit", { version: edVersion(), op: { op: "update_link", id: l.id, basis: $("#lbasis").value, tls: JSON.parse($("#ltls").value) } }).then(noteResult);
    $("#ldel").onclick = () => act("edit", { version: edVersion(), op: { op: "remove_link", id: l.id } }).then((v) => { SEL = null; noteResult(v); });
  }
}
function linkForm(src, dst) {
  const assets = VIEW.project.assets;
  $("#props").innerHTML = `<h3>Новая связь ${esc(src)} -> ${esc(dst)}</h3><p class="hint">Стрелка - от инициатора соединения.</p>
    <label>Протокол</label><select id="fp">${META.protocols.map((p) => `<option>${p}</option>`).join("")}</select>
    <label>Транспорт</label><select id="ft"><option>tcp</option><option>udp</option></select>
    <label>Порт (1-65535)</label><input id="fport" type="number" value="443"><label>Назначение</label><input id="fpur">
    <label>Слой</label><select id="fl">${META.layers.map((x) => `<option>${x}</option>`).join("")}</select>
    <label>TLS</label><select id="ftls"><option value="true">да</option><option value="false">нет</option><option value="null">неизвестно</option></select>
    <label>Данные</label>${assets.map((a) => `<label><input type="checkbox" class="fd" value="${a.id}"> ${esc(a.id)} ${esc(a.name)}</label>`).join("")}
    <label>Основание</label><input id="fbasis" placeholder="зачем разрешаем"><button class="primary" id="fadd">Создать связь</button>`;
  $("#fadd").onclick = () => act("edit", { version: edVersion(), op: { op: "add_link", src, dst, protocol: $("#fp").value, transport: $("#ft").value,
    port: Number($("#fport").value), purpose: $("#fpur").value, layer: $("#fl").value, tls: JSON.parse($("#ftls").value),
    data: [...document.querySelectorAll(".fd:checked")].map((x) => x.value), basis: $("#fbasis").value } }).then(noteResult);
}

// ---------- предложение ----------
$("#btn-gen").onclick = () => act("generate").then(() => msg("Предложение сформировано"));
$("#btn-acceptall").onclick = () => act("accept_all").then(() => msg("Изменения приняты, итоговая версия пересчитана"));
async function renderProposal() {
  $("#stalemark").innerHTML = VIEW.stale ? "<b class='lvl-error'>Предложение устарело: исходные данные изменились. Сформируйте заново.</b>" : "";
  const ch = VIEW.changes;
  $("#changes").innerHTML = ch.length ? `<p class="hint">Изменений: ${ch.length}. Принятые попадают в final; отказ требует причины и остаточного ограничения.</p>` +
    "<table><tr><th>Изменение</th><th>Описание</th><th>Правило</th><th>Решение</th></tr>" + ch.map((c) => `<tr class="diffrow ${c.review.status}" data-review="${esc(c.review.status)}"><td>${esc(c.kind)}<br><span class="hint">${esc(c.id)}</span></td>
    <td>${esc(c.text)}${c.review.status === "rejected" ? `<br><i>отказ: ${esc(c.review.reason)}; остаётся: ${esc(c.review.residual)}</i>` : ""}</td><td>${esc(c.basis || "")}</td>
    <td><button data-acc="${esc(c.id)}">Принять</button> <button data-rej="${esc(c.id)}">Отклонить</button></td></tr>`).join("") + "</table>" : "<p class='hint'>Сформируйте предложение.</p>";
  document.querySelectorAll("[data-acc]").forEach((b) => b.onclick = () => act("review", { change_id: b.dataset.acc, status: "accepted" }).then((v) => { const e = v.result.errors || []; e.length ? msg(e.join("; "), false) : msg("Принято"); }));
  document.querySelectorAll("[data-rej]").forEach((b) => b.onclick = () => {
    const reason = prompt("Причина отказа от рекомендации:"); if (!reason) return; const residual = prompt("Какое остаточное ограничение остаётся?"); if (!residual) return;
    act("review", { change_id: b.dataset.rej, status: "rejected", reason, residual }).then(() => msg("Отказ зафиксирован, проверки перезапущены"));
  });
  const P = VIEW.project;
  $("#decisions").innerHTML = (P.decisions || []).map((d) => `<details><summary><b>${esc(d.id)}</b> ${esc(d.title)} <span class="badge">${esc(d.status)}</span></summary>
    <p><b>Ответ:</b> ${esc(d.answers.map((a) => a.text + ": " + a.value).join("; "))}</p><p><b>Требование:</b> ${esc(d.requirement)}</p>
    <p><b>Правило ${esc(d.rule)}:</b> ${esc(d.condition)}</p><p><b>Решение:</b> ${esc(d.decision)}</p><p><b>Элементы:</b> ${esc(d.elements.join(", "))}</p>
    <p><b>Эффект:</b> ${esc(d.effect)}</p><p><b>Проверка:</b> ${esc(d.check)}</p><p><b>Ограничение:</b> ${esc(d.limitation)}</p><p class="hint">${esc(d.source)}</p></details>`).join("") || "<p class='hint'>Нет</p>";
  $("#excluded").innerHTML = (P.excluded || []).length ? table(["Средство", "Правило", "Причина", "Ответы"], P.excluded.map((e) => [e.name, e.rule, e.reason, e.answers])) : "<p class='hint'>Нет</p>";
  $("#conflicts").innerHTML = (P.conflicts || []).map((c) => `<div class="q"><b>${esc(c.id)}</b> ${esc(c.text)}<br><select data-cf="${esc(c.id)}"><option value="">выберите вариант</option>
    ${c.options.map((o) => `<option ${(P.conflict_resolution || {})[c.id] === o ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></div>`).join("") || "<p class='hint'>Нет</p>";
  document.querySelectorAll("[data-cf]").forEach((s) => s.onchange = () => s.value && act("resolve", { conflict: s.dataset.cf, choice: s.value }));
  window.filterDefense?.();
  if (P.versions.proposed) $("#propsvg").innerHTML = await (await fetch(`/api/projects/${encodeURIComponent(pid())}/diagram.svg?version=proposed&layers=network,admin`)).text();
  else $("#propsvg").innerHTML = "";
}

// ---------- проверки ----------
function findingsTable(f) {
  return f.length ? table(["Уровень", "Проверка", "Элемент", "Замечание", "Последствие", "Исправление"], f.map((x) => [H(`<span class="lvl-${x.level}">${x.level}</span>`), x.check + " " + x.title, x.element, x.message, x.consequence, x.fix])) : "<p>Замечаний нет.</p>";
}
$("#chkver").onchange = () => renderChecks(true);
function renderChecks(keep) {
  const vers = Object.keys(VIEW.analysis); const sel = $("#chkver");
  const cur = keep ? sel.value : VIEW.current;
  sel.innerHTML = vers.map((v) => `<option ${v === cur ? "selected" : ""}>${v}</option>`).join("");
  const an = VIEW.analysis[sel.value || cur]; if (!an) return;
  $("#findings").innerHTML = findingsTable(an.findings);
  $("#compres").innerHTML = "<p class=hint>Выберите узел и запустите эксперимент для этой версии.</p>";
  window.updateChecks?.(an);
  $("#paths").innerHTML = table(["Путь", "Итог", "Проверки"], an.paths.map((p) => [p.name, H(`<b>${esc(p.status)}</b>`), H(p.steps.map((s) => `${esc(s.check)}: <b>${esc(s.status)}</b> (${esc(s.basis)})`).join("<br>"))]));
  $("#flows").innerHTML = table(["Поток", "Данные", "Соединения", "Границы"], VIEW.flows.map((f) => [f.name, f.data.join(", "), f.hops.join(" | "), f.boundaries.join(", ")]));
  const arch = VIEW.project.versions[sel.value || cur];
  $("#compnode").innerHTML = arch.nodes.map((n) => `<option ${n.id === "proxy" ? "selected" : ""}>${esc(n.id)}</option>`).join("");
}
$("#btn-comp").onclick = async () => {
  const r = await api(`/api/projects/${encodeURIComponent(pid())}/compromise?version=${encodeURIComponent($("#chkver").value)}&node=${encodeURIComponent($("#compnode").value)}`);
  $("#compres").innerHTML = `<p>Узел <b>${esc(r.node)}</b>, идентичность: ${esc(r.identity || "нет сервисной роли")}</p><p>Прямые разрешённые связи: ${esc(r.direct.join(", ") || "нет")}</p>` +
    table(["Цель", "Доступ"], Object.entries(r.targets)) + `<p>Права идентичности: ${esc(r.rights.join("; ") || "нет")}</p>`;
};

// ---------- карточка ----------
function loadCard() {
  const base = `/api/projects/${encodeURIComponent(pid())}`;
  $("#cardframe").src = base + "/card.html?t=" + Date.now();
  $("#dl-json").href = base + "/export.json"; $("#dl-svg").href = base + "/diagram.svg?layers=network,admin"; $("#dl-card").href = base + "/card.html";
}
$("#btn-export").onclick = async () => {
  const r = await api(`/api/projects/${encodeURIComponent(pid())}/export`, {}); $("#exportres").textContent = "Сохранено в " + r.dir + ": " + r.files.join(", ");
};

(async () => { META = await api("/api/meta"); $("#ver").textContent = "v" + META.version; loadProjects(); })();

// Quick generation creates a separate project, preserving existing drafts.
$("#requestExample").onclick = () => {
  $("#requestName").value = "Интернет-магазин";
  $("#requestText").value = "Публичный сайт интернет-магазина на IaaS. Покупатели и администраторы. Нужна база данных. Персональные данные. Удалённое администрирование через VPN и bastion. MFA: да. Онлайн-оплата. Без загрузки файлов. Копии: да. RPO 24 часа, RTO 4 часа.";
};
$("#requestGenerate").onclick = async () => {
  const b = $("#requestGenerate"), text = $("#requestText").value.trim();
  if (!text) { $("#requestError").textContent = "Введите описание проекта."; return; }
  b.disabled = true; b.textContent = "Генерация…"; $("#requestError").textContent = "";
  try {
    VIEW = await api("/api/request", {name: $("#requestName").value.trim(), text});
    renderAll(); loadProjects(); showTab("proposal");
    msg("Предварительная схема создана. Проверьте распознанные ответы во вкладке «Ввод и уточнения».");
  } catch(e) { $("#requestError").textContent = e.message; }
  finally { b.disabled = false; b.textContent = "Сгенерировать архитектуру"; }
};

$("#btn-request-link").onclick=()=>{showTab("projects");$("#requestText").focus();};
