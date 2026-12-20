/* Biblioteca · catálogo personal cifrado.
   catalogo.bin = 'BIB1' + sal(16) + iteraciones(4, BE) + iv(12) + AES-GCM( [len json (4, BE)] [json] [jpgs…] ).
   La clave se deriva del PIN con PBKDF2-SHA256. Sin el PIN el archivo es ilegible.
   Lo que marcas (leído, tu nota…) se guarda solo en este iPad (localStorage). */
'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const norm = s => String(s ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
const EST = {pendiente:'Pendiente', leyendo:'Leyendo', leido:'Leído', abandonado:'Abandonado'};
let DB = null, BUF = null, VIEW = 'lib', urls = new Map();
let F = {q:'', g:'', e:'', nota:'', sp:'', fmt:'', orden:'nota', nuevos:false};
const MARK_KEY = 'bib-marcas';
let M = JSON.parse(localStorage.getItem(MARK_KEY) || '{}');
const saveM = () => localStorage.setItem(MARK_KEY, JSON.stringify(M));
const est = b => (M[b.id] && M[b.id].e) || 'pendiente';

/* ---------- Clave recordada (IndexedDB, clave no extraíble) ---------- */
function idb() { return new Promise((ok, ko) => { const r = indexedDB.open('bib', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); }
async function kget() { try { const d = await idb(); return await new Promise(ok => { const q = d.transaction('k').objectStore('k').get('key'); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); }); } catch { return null; } }
async function kput(v) { try { const d = await idb(); await new Promise(ok => { const t = d.transaction('k', 'readwrite'); v ? t.objectStore('k').put(v, 'key') : t.objectStore('k').delete('key'); t.oncomplete = ok; t.onerror = ok; }); } catch {} }

async function fetchBin() {
  const r = await fetch('catalogo.bin', {cache: 'no-cache'}).catch(() => null) || await caches.match('catalogo.bin');
  if (!r || !r.ok) throw new Error('No se pudo cargar el catálogo');
  return new Uint8Array(await r.arrayBuffer());
}
async function derive(pin, salt, it) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:it, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['decrypt']);
}
async function open(bin, key) {
  const iv = bin.slice(24, 36);
  const plain = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, bin.slice(36)));
  const n = new DataView(plain.buffer).getUint32(0);
  DB = JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + n)));
  BUF = plain.subarray(4 + n);
}
async function unlock(pin) {
  const bin = await fetchBin();
  if (String.fromCharCode(...bin.slice(0, 4)) !== 'BIB1') throw new Error('Archivo de catálogo no válido');
  const salt = bin.slice(4, 20), it = new DataView(bin.buffer, bin.byteOffset + 20, 4).getUint32(0);
  let key;
  if (pin == null) { const s = await kget(); if (!s || s.salt !== [...salt].join(',')) return false; key = s.key; }
  else key = await derive(pin, salt, it);
  await open(bin, key);
  if (pin != null && $('#remember').checked) await kput({key, salt: [...salt].join(',')});
  return true;
}
async function tryUnlock() {
  const pin = $('#pin').value.trim(); if (!pin) return;
  $('#unlock').disabled = true; $('#lockmsg').textContent = ''; $('#lockinfo').textContent = 'Abriendo…';
  try { await unlock(pin); start(); }
  catch (e) { $('#lockmsg').textContent = e.name === 'OperationError' ? 'PIN incorrecto' : (e.message || 'Error'); $('#lockinfo').textContent = 'Escribe tu PIN para abrir el catálogo'; }
  $('#unlock').disabled = false;
}
$('#unlock').onclick = tryUnlock;
$('#pin').addEventListener('keydown', e => { if (e.key === 'Enter') tryUnlock(); });

/* ---------- Utilidades de pintado ---------- */
function cover(b) {
  if (b.co == null) return null;
  if (!urls.has(b.co)) urls.set(b.co, URL.createObjectURL(new Blob([BUF.subarray(b.co, b.co + b.cl)], {type:'image/jpeg'})));
  return urls.get(b.co);
}
function hue(s) { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; }
function coverHTML(b, miss) {
  const u = miss ? null : cover(b);
  const nota = b.nota != null ? `<div class="badge${b.nota <= 4 ? ' mal' : ''}">${String(b.nota).replace('.', ',')}</div>` : '';
  const nu = !miss && b.nuevo ? '<div class="new">NUEVO</div>' : '';
  const e = miss ? '' : est(b);
  const st = e && e !== 'pendiente' ? `<div class="st ${e}">${EST[e]}</div>` : miss ? '<div class="st abandonado">Te falta</div>' : '';
  const ph = u ? `<img loading="lazy" src="${u}" alt="">` :
    `<div class="ph" style="background:linear-gradient(160deg,hsl(${hue(b.t + b.a)},35%,30%),hsl(${hue(b.a)},30%,16%))"><span>${esc(b.t)}</span><small>${esc(b.a)}</small></div>`;
  return `<div class="cv">${ph}${nota}${nu}${st}</div>`;
}
const chilis = n => n ? `<span class="sp">${'🌶'.repeat(n)}</span>` : '';
function cardHTML(b, i) {
  return `<div class="card" data-i="${i}">${coverHTML(b)}<div class="t">${esc(b.t)}</div><div class="a">${esc(b.a)} ${chilis(b.sp)}</div></div>`;
}
function missHTML(f) {
  return `<div class="card miss">${coverHTML({t:f.t, a:f.a, nota:f.nota}, true)}<div class="t">${esc(f.t)}</div><div class="a">${esc(f.a)}</div></div>`;
}
const sagaName = b => b.s ? `${b.s}${b.n ? ' · nº ' + String(+b.n.split('.')[0] ? b.n.replace(/^0/, '') : b.n) : ''}` : '';
function toast(t) { const d = document.createElement('div'); d.className = 'toast'; d.textContent = t; document.body.appendChild(d); setTimeout(() => d.remove(), 2200); }

/* ---------- Arranque ---------- */
function start() {
  $('#lock').classList.add('hide'); $('#app').classList.remove('hide');
  DB.libros.forEach((b, i) => { b.i = i; b._q = norm([b.t, b.a, b.s, b.g, (b.cats || []).join(' '), b.tipo].join(' ')); });
  DB.generos = [...new Set(DB.libros.map(b => b.g).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'es'));
  DB.cats = [...new Set(DB.libros.flatMap(b => b.cats || []))].sort((a, b) => a.localeCompare(b, 'es'));
  document.querySelectorAll('nav button').forEach(b => b.onclick = () => go(b.dataset.v));
  $('#q').addEventListener('input', e => { F.q = e.target.value; if (VIEW !== 'lib') go('lib'); else render(); });
  $('#main').addEventListener('click', e => { const c = e.target.closest('.card[data-i]'); if (c) ficha(DB.libros[+c.dataset.i]); });
  go('lib');
}
function go(v) {
  VIEW = v; document.querySelectorAll('nav button').forEach(b => b.classList.toggle('on', b.dataset.v === v));
  $('#vtitle').textContent = {lib:'Biblioteca', sagas:'Sagas', leer:'¿Qué leo?', faltan:'Te faltan', ajustes:'Ajustes'}[v];
  $('#searchbox').classList.toggle('hide', !(v === 'lib' || v === 'sagas'));
  filtros(); render(); window.scrollTo(0, 0);
}
function filtros() {
  const el = $('#filters');
  if (VIEW !== 'lib') { el.innerHTML = ''; el.classList.add('hide'); return; }
  el.classList.remove('hide');
  const opt = (k, lbl, list) => `<select data-k="${k}"><option value="">${lbl}</option>${list.map(([v, t]) => `<option value="${esc(v)}"${F[k] == v ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>`;
  el.innerHTML =
    opt('orden', 'Orden', [['nota','Mejor nota'],['exito','Más éxito'],['titulo','Título'],['autor','Autor'],['spicy','Más picante'],['azar','Al azar']]).replace('<option value="">Orden</option>', '') +
    opt('g', 'Género', [...DB.generos.map(g => [g, g]), ...DB.cats.map(c => ['#' + c, '· ' + c])]) +
    opt('e', 'Lectura', Object.entries(EST)) +
    opt('nota', 'Nota', [['9','9 o más'],['8','8 o más'],['7','7 o más'],['6','6 o más']]) +
    opt('sp', 'Spicy', [['1','🌶 o más'],['2','🌶🌶 o más'],['3','🌶🌶🌶 o más'],['4','🌶🌶🌶🌶 o más'],['5','🌶🌶🌶🌶🌶']]) +
    opt('fmt', 'Formato', [['epub','EPUB'],['pdf','PDF']]) +
    `<button class="chip${F.nuevos ? ' on' : ''}" data-nuevos>Nuevos</button>` +
    (F.g || F.e || F.nota || F.sp || F.fmt || F.nuevos || F.q ? '<button class="chip" data-reset>✕ Quitar filtros</button>' : '');
  el.querySelectorAll('select').forEach(s => s.onchange = () => { F[s.dataset.k] = s.value; filtros(); render(); });
  const n = el.querySelector('[data-nuevos]'); n.onclick = () => { F.nuevos = !F.nuevos; filtros(); render(); };
  const r = el.querySelector('[data-reset]'); if (r) r.onclick = () => { F = {...F, q:'', g:'', e:'', nota:'', sp:'', fmt:'', nuevos:false}; $('#q').value = ''; filtros(); render(); };
}
function filtrar() {
  const words = norm(F.q).split(/\s+/).filter(Boolean);
  let L = DB.libros.filter(b =>
    words.every(w => b._q.includes(w)) &&
    (!F.g || (F.g[0] === '#' ? (b.cats || []).includes(F.g.slice(1)) : b.g === F.g)) &&
    (!F.e || est(b) === F.e) && (!F.nota || (b.nota || 0) >= +F.nota) && (!F.sp || (b.sp || 0) >= +F.sp) &&
    (!F.fmt || b.f === F.fmt) && (!F.nuevos || b.nuevo));
  const cmp = {
    nota: (a, b) => (b.nota || 0) - (a.nota || 0) || b.ex - a.ex || a.a.localeCompare(b.a, 'es') || (a.s + a.n).localeCompare(b.s + b.n, 'es', {numeric:true}),
    exito: (a, b) => b.ex - a.ex || (b.nota || 0) - (a.nota || 0),
    titulo: (a, b) => a.t.localeCompare(b.t, 'es'),
    autor: (a, b) => a.a.localeCompare(b.a, 'es') || (a.s + a.n).localeCompare(b.s + b.n, 'es', {numeric:true}) || a.t.localeCompare(b.t, 'es'),
    spicy: (a, b) => (b.sp || 0) - (a.sp || 0) || (b.nota || 0) - (a.nota || 0),
  }[F.orden];
  if (cmp) L.sort(cmp); else for (let i = L.length - 1; i > 0; i--) { const j = Math.random() * (i + 1) | 0; [L[i], L[j]] = [L[j], L[i]]; }
  return L;
}

/* Pinta por tandas para que vaya fluido con 1.600 portadas */
let io = null;
function gridChunks(L, el) {
  if (io) io.disconnect();
  let n = 0; const step = 90;
  const grid = document.createElement('div'); grid.className = 'grid'; el.appendChild(grid);
  const sentinel = document.createElement('div'); sentinel.style.height = '1px'; el.appendChild(sentinel);
  const more = () => { grid.insertAdjacentHTML('beforeend', L.slice(n, n + step).map(b => cardHTML(b, b.i)).join('')); n += step; if (n >= L.length) io.disconnect(); };
  io = new IntersectionObserver(e => { if (e[0].isIntersecting) more(); }, {rootMargin: '900px'});
  more(); if (n < L.length) io.observe(sentinel);
}
function render() {
  const m = $('#main'); m.innerHTML = '';
  if (VIEW === 'lib') {
    const L = filtrar();
    m.insertAdjacentHTML('beforeend', `<div class="sec-h" style="margin-top:0"><span>${L.length} libro${L.length === 1 ? '' : 's'}</span></div>`);
    if (!L.length) m.innerHTML += '<div class="empty">No hay libros con estos filtros.</div>';
    else gridChunks(L, m);
  } else if (VIEW === 'sagas') sagas(m);
  else if (VIEW === 'leer') leer(m);
  else if (VIEW === 'faltan') faltan(m);
  else ajustes(m);
}

/* ---------- Sagas ---------- */
function sagas(m) {
  const by = new Map();
  for (const b of DB.libros) if (b.s) { const k = b.a + '|' + b.s; if (!by.has(k)) by.set(k, {a:b.a, s:b.s, l:[], f:[]}); by.get(k).l.push(b); }
  for (const f of DB.faltan) if (f.s) { const k = f.a + '|' + f.s; if (by.has(k)) by.get(k).f.push(f); }
  const words = norm(F.q).split(/\s+/).filter(Boolean);
  let S = [...by.values()].filter(x => x.l.length + x.f.length > 1 && words.every(w => norm(x.a + ' ' + x.s + ' ' + x.l.map(b => b.t).join(' ')).includes(w)));
  S.forEach(x => { x.nota = Math.max(...x.l.map(b => b.nota || 0)); x.leidos = x.l.filter(b => est(b) === 'leido').length; x.activa = x.l.some(b => est(b) === 'leyendo' || est(b) === 'leido'); });
  S.sort((a, b) => b.activa - a.activa || b.nota - a.nota || a.s.localeCompare(b.s, 'es'));
  m.innerHTML = `<div class="sec-h" style="margin-top:0"><span>${S.length} sagas · primero las que estás leyendo</span></div>`;
  const key = x => parseFloat(x.n) || 0;
  m.insertAdjacentHTML('beforeend', S.map(x => {
    const items = [...x.l.map(b => ({b, n:b.n})), ...x.f.map(f => ({f, n:f.n}))].sort((p, q) => key(p) - key(q));
    const tot = x.l.length + x.f.length;
    return `<div class="saga"><h4>${esc(x.s)}</h4><div class="meta">${esc(x.a)} · tienes ${x.l.length}${x.f.length ? ' de ' + tot : ''} · leídos ${x.leidos}</div>
      <div class="bar"><i style="width:${Math.round(100 * x.leidos / tot)}%"></i></div>
      <div class="row">${items.map(o => o.b ? cardHTML(o.b, o.b.i) : missHTML(o.f)).join('')}</div></div>`;
  }).join(''));
}

/* ---------- ¿Qué leo? ---------- */
function leer(m) {
  const libres = DB.libros.filter(b => est(b) === 'pendiente' && (b.nota || 0) > 4);
  const leyendo = DB.libros.filter(b => est(b) === 'leyendo');
  // siguiente tomo de sagas empezadas
  const sig = [];
  const by = new Map(); DB.libros.filter(b => b.s).forEach(b => { const k = b.a + '|' + b.s; (by.get(k) || by.set(k, []).get(k)).push(b); });
  for (const l of by.values()) {
    if (!l.some(b => est(b) === 'leido')) continue;
    l.sort((p, q) => (parseFloat(p.n) || 0) - (parseFloat(q.n) || 0));
    const nx = l.find(b => est(b) === 'pendiente' && !String(b.n).includes('.')) || l.find(b => est(b) === 'pendiente');
    if (nx && !l.some(b => est(b) === 'leyendo')) sig.push(nx);
  }
  const top = n => [...n].sort((a, b) => (b.nota || 0) - (a.nota || 0) || b.ex - a.ex);
  const primeros = libres.filter(b => !b.s || !String(b.n).trim() || (parseFloat(b.n) || 0) <= 1);
  const sec = (t, sub, L) => L.length ? `<div class="sec-h"><h3>${t}</h3><span>${sub}</span></div><div class="row">${L.map(b => cardHTML(b, b.i)).join('')}</div>` : '';
  const azar = top(libres.filter(b => (b.nota || 0) >= 7.5));
  m.innerHTML =
    `<div class="card-s" style="margin-top:4px"><h4>¿No sabes qué leer?</h4><p style="margin:0 0 12px;color:var(--mut)">Te elijo uno al azar entre tus pendientes con nota 7,5 o más.</p><button class="btn" id="azar">🎲 Elígeme uno</button></div>` +
    sec('Leyendo ahora', '', leyendo) +
    sec('Sigue tu saga', 'el siguiente tomo de lo que ya has empezado', sig) +
    sec('Lo mejor que aún no has leído', 'primeros de saga y libros sueltos', top(primeros).slice(0, 30)) +
    sec('Con mucho picante', '🌶🌶🌶 o más, mejor valorados', top(primeros.filter(b => (b.sp || 0) >= 3)).slice(0, 30)) +
    sec('Thriller y misterio', '', top(primeros.filter(b => /thriller|negra|misterio|polic|suspense/i.test(b.g))).slice(0, 25)) +
    sec('Fantasía y ciencia ficción', '', top(primeros.filter(b => /fantas|ciencia|romantasy|distop/i.test(b.g))).slice(0, 25)) +
    sec('Nuevos en tu biblioteca', '', top(libres.filter(b => b.nuevo)).slice(0, 30));
  $('#azar').onclick = () => { if (azar.length) ficha(azar[Math.random() * azar.length | 0]); };
}

/* ---------- Te faltan ---------- */
function faltan(m) {
  const L = [...DB.faltan].sort((a, b) => (b.nota || 0) - (a.nota || 0));
  m.innerHTML = `<div class="sec-h" style="margin-top:0"><span>${L.length} libros recomendados que no tienes, de mejor a peor</span></div><div class="list">` +
    L.map(f => `<div class="it"><b>${String(f.nota ?? '').replace('.', ',')}</b><div class="x">${esc(f.t)}<small>${esc(f.a)}${f.s ? ' · ' + esc(f.s) + (f.n ? ' ' + esc(f.n) : '') : ''}${f.g ? ' · ' + esc(f.g) : ''}</small>${f.com ? `<small>${esc(f.com)}</small>` : ''}</div><span class="tag">${f.st && f.st.includes('saga') ? 'de tu saga' : 'recomendado'}</span></div>`).join('') + '</div>';
}

/* ---------- Ajustes ---------- */
function ajustes(m) {
  const c = k => DB.libros.filter(b => est(b) === k).length;
  m.innerHTML = `
  <div class="card-s"><h4>Tu biblioteca</h4><div class="stats">
    <div><b>${DB.libros.length}</b>libros</div><div><b>${new Set(DB.libros.map(b => b.a)).size}</b>autores</div>
    <div><b>${c('leido')}</b>leídos</div><div><b>${c('leyendo')}</b>leyendo</div><div><b>${DB.faltan.length}</b>te faltan</div>
    <div><b>${DB.libros.filter(b => b.nuevo).length}</b>nuevos</div></div>
    <p style="color:var(--mut);margin:12px 0 0">Catálogo del ${esc(DB.fecha)}. Lo que marcas (leído, tu nota, notas) se guarda solo en este iPad.</p></div>
  <div class="card-s"><h4>Copia de lo que has marcado</h4><p style="color:var(--mut);margin:0 0 12px">Guárdala en Archivos o Drive por si cambias de iPad o borras la app.</p>
    <div class="acts" style="margin:0"><button class="btn" id="exp">Guardar copia</button><label class="btn sec" style="text-align:center">Recuperar copia<input type="file" id="imp" accept=".json,application/json" hidden></label></div></div>
  <div class="card-s"><h4>Bloquear</h4><p style="color:var(--mut);margin:0 0 12px">Olvida el PIN en este iPad; la próxima vez te lo pedirá.</p><button class="btn sec" id="lockb">Bloquear ahora</button></div>
  <div class="card-s"><h4>Cómo abrir un libro</h4><p style="color:var(--mut);margin:0"><b>EPUB:</b> pulsa <b>Copiar para buscar en Archivos</b>, abre la app <b>Archivos</b> › Drive › IPAD › LIBROS, pega en el buscador, mantén pulsado el libro › <b>Compartir</b> › <b>Libros</b>. Desde la app de Drive no funciona: Drive no le dice al iPad que es un libro. <b>PDF:</b> <b>Abrir en Drive</b> funciona bien. Lo que mandes a Libros queda guardado allí, también sin conexión.</p></div>`;
  $('#exp').onclick = () => {
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(M, null, 1)], {type:'application/json'}));
    a.download = `biblioteca-marcas-${new Date().toISOString().slice(0, 10)}.json`; a.click();
  };
  $('#imp').onchange = async e => { try { const d = JSON.parse(await e.target.files[0].text()); M = {...M, ...d}; saveM(); toast('Copia recuperada'); render(); } catch { toast('Ese archivo no es una copia válida'); } };
  $('#lockb').onclick = async () => { await kput(null); location.reload(); };
}

/* ---------- Ficha del libro ---------- */
function ficha(b) {
  const sh = $('#sheet'), mk = M[b.id] || {};
  const drive = `https://drive.google.com/file/d/${b.id}/view`;
  const misma = b.s ? DB.libros.filter(x => x.s === b.s && x.a === b.a).sort((p, q) => (parseFloat(p.n) || 0) - (parseFloat(q.n) || 0)) : [];
  const exito = '★'.repeat(b.ex) + '☆'.repeat(5 - b.ex);
  sh.innerHTML = `<div class="sheet"><button class="close" aria-label="Cerrar">✕</button>
    <div class="sh-top">${coverHTML(b)}<div>
      <h2>${esc(b.t)}</h2><div class="au">${esc(b.a)}</div>${b.s ? `<div class="sg">${esc(sagaName(b))}</div>` : ''}
      <div class="kv">${b.nota != null ? `<div>Nota <b>${String(b.nota).replace('.', ',')}</b></div>` : ''}<div>Éxito <b style="color:var(--acc)">${exito}</b></div>
        ${b.sp ? `<div>Spicy ${chilis(b.sp)}</div>` : ''}<div>Formato <b>${b.f.toUpperCase()}</b></div></div>
      ${b.nota != null && b.nota <= 4 ? '<div class="warn" style="margin-top:8px">⚠️ Está en tu lista de «No leer»</div>' : ''}
    </div></div>
    <div class="tags">${[...new Set([b.g, b.tipo, ...(b.cats || [])].filter(Boolean).map(x => x.trim()))].map(c => `<span class="tag">${esc(c)}</span>`).join('')}${b.amb ? `<span class="tag">📍 ${esc(b.amb)}</span>` : ''}</div>
    ${b.com ? `<div class="blk"><h5>Mi valoración</h5><p>${esc(b.com)}</p></div>` : ''}
    ${b.dq ? `<div class="blk"><h5>De qué va</h5><p>${esc(b.dq)}</p></div>` : ''}
    ${b.av ? `<div class="blk"><h5>Avisos de contenido</h5><p class="warn">${esc(b.av)}</p></div>` : ''}
    ${b.res ? `<div class="blk"><h5>Sinopsis</h5><p>${esc(b.res)}</p></div>` : ''}
    <div class="blk"><h5>Dónde está</h5><p>Archivos › Google Drive › IPAD › LIBROS › ${esc((b.dir || b.L || '').split('/').join(' › '))}</p></div>
    ${b.f === 'epub'
      ? `<div class="acts"><button class="btn" id="copiar">📋 Copiar para buscar en Archivos</button></div>
    <p style="color:var(--mut);font-size:13px;margin:8px 0 0">Los EPUB no se abren desde Drive. Abre la app <b>Archivos</b> › Drive › IPAD › LIBROS, pega en el buscador y mantén pulsado el libro › <b>Compartir</b> › <b>Libros</b>.</p>`
      : `<div class="acts"><button class="btn" id="copiar">📋 Copiar título</button><a class="btn sec" href="${drive}" target="_blank" rel="noopener">Abrir en Drive</a></div>
    <p style="color:var(--mut);font-size:13px;margin:8px 0 0">Los PDF se ven bien en Drive. También puedes buscarlo en <b>Archivos</b> con el título copiado y mandarlo a <b>Libros</b>.</p>`}
    <div class="seg">${Object.entries(EST).map(([k, t]) => `<button data-e="${k}" class="${(mk.e || 'pendiente') === k ? 'on' : ''}">${t}</button>`).join('')}</div>
    <div class="mine">Mi nota <select id="mi"><option value="">—</option>${[10,9,8,7,6,5,4,3,2,1].map(n => `<option${mk.mi == n ? ' selected' : ''}>${n}</option>`).join('')}</select>
      ${mk.d ? `<span>· ${EST[mk.e] || ''} el ${esc(mk.d)}</span>` : ''}</div>
    <textarea id="mnota" placeholder="Tus apuntes sobre este libro…">${esc(mk.n || '')}</textarea>
    ${misma.length > 1 ? `<div class="sec-h"><h3>${esc(b.s)}</h3><span>${misma.length} tomos</span></div><div class="row" id="srow">${misma.map(x => cardHTML(x, x.i)).join('')}</div>` : ''}
  </div>`;
  sh.classList.remove('hide'); document.body.style.overflow = 'hidden';
  const upd = (o) => { M[b.id] = {...(M[b.id] || {}), ...o}; if (!M[b.id].e && !M[b.id].mi && !M[b.id].n) delete M[b.id]; saveM(); };
  sh.querySelectorAll('.seg button').forEach(x => x.onclick = () => {
    upd({e: x.dataset.e === 'pendiente' ? undefined : x.dataset.e, d: new Date().toLocaleDateString('es-ES')});
    sh.querySelectorAll('.seg button').forEach(y => y.classList.toggle('on', y === x)); render();
  });
  $('#copiar').onclick = async () => { const t = b.file ? b.file.replace(/\.[^.]+$/, '') : b.t; try { await navigator.clipboard.writeText(t); toast('Título copiado: ábrelo en Archivos'); } catch { prompt('Copia este título:', t); } };
  $('#mi').onchange = e => upd({mi: e.target.value || undefined});
  $('#mnota').oninput = e => upd({n: e.target.value || undefined});
  const srow = $('#srow'); if (srow) srow.onclick = e => { const c = e.target.closest('.card[data-i]'); if (c) ficha(DB.libros[+c.dataset.i]); };
  const close = () => { sh.classList.add('hide'); sh.innerHTML = ''; document.body.style.overflow = ''; };
  sh.querySelector('.close').onclick = close;
  sh.onclick = e => { if (e.target === sh) close(); };
}

/* ---------- Inicio: si el PIN está recordado, entra directo ---------- */
(async () => {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  try { if (await unlock(null)) return start(); } catch {}
  $('#lock').classList.remove('hide');
  setTimeout(() => $('#pin').focus(), 300);
})();
