// gv-web's page script. It never sees a key. A revealed or copied value, an
// opened config document and a minted token do reach this page, because on
// a hosted UI there is no other way to the person looking at it; each is
// dropped from the document as soon as it has been used. The passphrase is
// sent once per unseal or step-up and never kept.
'use strict';

(function theme() {
  let stored = null;
  try { stored = localStorage.getItem('gv-theme'); } catch (_) { /* no storage */ }
  const dark = stored ? stored === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.classList.toggle('dark', dark);
})();

const HEADERS = { 'X-GV-UI': '1', 'Content-Type': 'application/json' };
const MASK = '••••••••••••';
let pinger = null;
let ticker = null;

class Refused extends Error {
  constructor(message, status, body) { super(message); this.status = status; this.body = body || {}; }
}

function $(sel, root) { return (root || document).querySelector(sel); }
function $$(sel, root) { return Array.from((root || document).querySelectorAll(sel)); }

async function api(path, body, method) {
  const post = (method || 'POST') === 'POST';
  let r;
  try {
    r = await fetch(path, {
      method: post ? 'POST' : 'GET',
      headers: post ? HEADERS : { 'X-GV-UI': '1' },
      body: post ? JSON.stringify(body || {}) : undefined,
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch (_) {
    show('stopped');
    throw new Refused('gv-web is not answering', 0);
  }
  // 401 is only ever "no session": a wrong passphrase is 403.
  if (r.status === 401) { show('locked'); throw new Refused('sealed', 401); }
  let j = {};
  try { j = await r.json(); } catch (_) { /* empty body */ }
  if (!r.ok) throw new Refused(j.message || ('HTTP ' + r.status), r.status, j);
  return j;
}

// Sealed or unreachable: keep nothing that was on screen.
function show(which) {
  const main = $('main.main');
  if (main) main.replaceChildren();
  $$('[data-modal]').forEach(m => { m.hidden = true; });
  $$('input[type=password]').forEach(i => { i.value = ''; });
  const o = $('[data-overlay="' + which + '"]');
  if (o) o.hidden = false;
  if (pinger) clearInterval(pinger);
  if (ticker) clearInterval(ticker);
}

let toastTimer = null;
function toast(title, detail) {
  const t = $('[data-toast]');
  if (!t) return;
  const b = document.createElement('div');
  b.className = 'b';
  b.textContent = title;
  const d = document.createElement('div');
  d.className = 'muted small';
  d.textContent = detail || '';
  t.replaceChildren(b, d);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 6000);
}

function openModal(name) {
  const m = $('[data-modal="' + name + '"]');
  if (!m) return null;
  m.hidden = false;
  const first = $('input:not([type=hidden]), textarea', m);
  if (first) first.focus();
  return m;
}

function clock(secs) {
  const s = Math.max(0, Math.floor(secs));
  return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
}

// A plain question, for changes no step-up guards.
function ask(text) {
  const m = openModal('ask');
  $('[data-ask-text]', m).textContent = text;
  return new Promise(resolve => {
    const done = v => { m.hidden = true; resolve(v); };
    $('[data-ask-ok]', m).onclick = () => done(true);
    $$('[data-close]', m).forEach(b => { b.onclick = () => done(false); });
  });
}

// One value, shown for a few seconds, then gone from the document.
async function reveal(btn) {
  if (btn.hideNow) { btn.hideNow(); return; }
  const scope = btn.closest('.trow, .ver');
  const cell = $('[data-value]', scope);
  const count = $('[data-countdown]', scope);
  let j;
  try { j = await api('/api/reveal', JSON.parse(btn.dataset.reveal)); } catch (e) {
    if (e.status) toast('not revealed', e.message);
    return;
  }
  cell.textContent = j.value;
  cell.classList.remove('mask');
  btn.classList.add('on');
  let left = j.hide_after;
  j = null;
  const paint = () => { if (count) count.textContent = 'hides in ' + left + ' s'; };
  const timer = setInterval(() => { left -= 1; if (left <= 0) btn.hideNow(); else paint(); }, 1000);
  paint();
  btn.hideNow = () => {
    clearInterval(timer);
    cell.textContent = MASK;
    cell.classList.add('mask');
    if (count) count.textContent = '';
    btn.classList.remove('on');
    btn.hideNow = null;
  };
}

// The value comes to this page and goes to this device's clipboard: the
// host has no clipboard that is the viewer's.
async function copy(btn) {
  const body = JSON.parse(btn.dataset.copy);
  let j;
  try { j = await api('/api/copy', body); } catch (e) {
    if (e.status) toast('not copied', e.message);
    return;
  }
  try {
    await navigator.clipboard.writeText(j.value);
    toast('copied ' + body.name, 'it came through this page to this device\'s clipboard, and it is not cleared for you: copy something else when you are done.');
  } catch (_) {
    toast('not copied', 'this browser would not write to the clipboard; reveal the value instead. the read was still recorded.');
  }
  j = null;
}

async function action(btn) {
  if (btn.dataset.ask && !(await ask(btn.dataset.ask))) return;
  try {
    await api(btn.dataset.api, JSON.parse(btn.dataset.body));
    location.reload();
  } catch (e) {
    if (e.status) toast('refused', e.message);
  }
}

async function submitForm(form) {
  const body = Object.fromEntries(new FormData(form).entries());
  const err = $('[data-form-error]', form);
  const button = $('button[type=submit]', form);
  if (button) button.disabled = true;
  if (err) err.hidden = true;
  let failed = false;
  try {
    const j = await api(form.dataset.form, body);
    if (j.message) { toast('done', j.message); form.reset(); } else location.reload();
  } catch (e) {
    failed = true;
    if (err) { err.textContent = e.message; err.hidden = false; } else if (e.status) toast('refused', e.message);
  } finally {
    if (button) button.disabled = false;
    // Never leave a typed secret or passphrase in the page. An editor
    // keeps its text when a save is refused, so the edit is not lost.
    $$('textarea[name=value], input[type=password]', form).forEach(t => { t.value = ''; });
    if (!(failed && form.hasAttribute('data-keep'))) {
      $$('textarea[name=body]', form).forEach(t => { if (!form.hasAttribute('data-keep')) t.value = ''; });
    }
  }
}

// A critical operation. gv-web parses and holds it, says what it holds, and
// performs that, and only that, when the passphrase is right.
async function stepUp(path, body) {
  let j;
  try { j = await api(path, body); } catch (e) {
    if (e.status) toast('not asked', e.message);
    return;
  }
  const m = openModal('stepup');
  const form = $('[data-stepup-form]', m);
  const input = $('input[name=passphrase]', m);
  const state = $('[data-stepup-state]', m);
  const dot = $('[data-stepup-dot]', m);
  const leftEl = $('[data-stepup-left]', m);
  const err = $('[data-form-error]', m);
  const ok = $('[data-stepup-ok]', m);
  const field = input.closest('.field');
  $('[data-stepup-title]', m).textContent = j.title;
  $('[data-stepup-lines]', m).replaceChildren(...j.lines.map(line => {
    const d = document.createElement('div');
    d.className = 'mono';
    d.textContent = line;
    return d;
  }));
  state.textContent = 'waiting for the ' + j.asks_for;
  dot.className = 'dot amber pulse';
  err.hidden = true;
  field.hidden = false;
  ok.hidden = false;
  ok.disabled = false;
  input.value = '';
  input.focus();
  let finished = false;
  let open = true;
  let left = j.lapses_in;
  const paint = () => { leftEl.textContent = open ? 'lapses in ' + clock(left) : ''; };
  const timer = setInterval(() => {
    left -= 1;
    if (left <= 0 && open) {
      open = false;
      ok.disabled = true;
      state.textContent = 'lapsed: nothing was changed';
      dot.className = 'dot bad';
    }
    paint();
  }, 1000);
  paint();
  const close = () => { clearInterval(timer); input.value = ''; m.hidden = true; form.onsubmit = null; };
  form.onsubmit = async ev => {
    ev.preventDefault();
    if (!open) return;
    ok.disabled = true;
    err.hidden = true;
    const passphrase = input.value;
    input.value = '';
    let r;
    try { r = await api('/api/stepup/confirm', { id: j.stepup, passphrase }); } catch (e) {
      if (!e.status || e.status === 401) return;
      err.textContent = e.message;
      err.hidden = false;
      if (e.status === 410) { open = false; state.textContent = 'nothing was changed'; dot.className = 'dot bad'; }
      else if (e.status === 400) { open = false; finished = true; state.textContent = 'the passphrase was right, and the operation failed'; dot.className = 'dot bad'; field.hidden = true; ok.hidden = true; }
      else { ok.disabled = false; input.focus(); }
      paint();
      return;
    }
    open = false;
    finished = true;
    paint();
    if (r.token) { close(); tokenDialog(r.token, r.message); return; }
    // A new project's kit is ready: the projects page takes it from here.
    if (r.kit) { close(); location.assign('/projects'); return; }
    state.textContent = r.message;
    dot.className = 'dot ok';
    field.hidden = true;
    ok.hidden = true;
  };
  $$('[data-close]', m).forEach(b => {
    b.onclick = async () => {
      if (open) { try { await api('/api/stepup/cancel', { id: j.stepup }); } catch (_) { /* gone */ } }
      close();
      if (finished) location.reload();
    };
  });
}

// A minted token, once. It is fetched only when asked for, kept in this
// closure, and forgotten when the dialog closes.
function tokenDialog(id, message) {
  const m = openModal('token');
  const value = $('[data-token-value]', m);
  const leftEl = $('[data-token-left]', m);
  $('[data-token-about]', m).textContent = message + '. this is the only time it can be collected.';
  value.textContent = MASK;
  value.classList.add('mask');
  let held = null;
  let shown = false;
  let left = 120;
  const timer = setInterval(() => {
    left -= 1;
    leftEl.textContent = held ? '' : (left > 0 ? 'collect within ' + clock(left) : 'lapsed');
  }, 1000);
  const take = async () => {
    if (!held) held = await api('/api/token/take', { id });
    return held;
  };
  $$('[data-token]', m).forEach(b => {
    b.onclick = async () => {
      let t;
      try { t = await take(); } catch (e) {
        if (e.status) toast('not collected', e.message);
        return;
      }
      if (b.dataset.token === 'show') {
        shown = !shown;
        value.textContent = shown ? t.token : MASK;
        value.classList.toggle('mask', !shown);
      } else if (b.dataset.token === 'copy') {
        try {
          await navigator.clipboard.writeText(t.token);
          toast('token copied', 'to this device\'s clipboard. it is not cleared for you.');
        } catch (_) {
          toast('not copied', 'this browser would not write to the clipboard; show the token, or download it.');
        }
      } else {
        const url = URL.createObjectURL(new Blob([t.token + '\n'], { type: 'text/plain' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = t.file;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast('token downloaded', t.file + ' · make it readable only by its user (chmod 600) where it will be used.');
      }
    };
  });
  $$('[data-close]', m).forEach(b => {
    b.onclick = async () => {
      clearInterval(timer);
      held = null;
      value.textContent = MASK;
      try { await api('/api/token/done', { id }); } catch (_) { /* gone */ }
      m.hidden = true;
      location.reload();
    };
  });
}

// A new project's recovery kit, once, saved as a file by this browser. It
// is held here only long enough to be handed to the download, and it is for
// a project that does not exist yet.
async function kitDownload(btn) {
  btn.disabled = true;
  let r;
  try {
    r = await fetch('/api/project/kit', {
      method: 'POST', headers: HEADERS, body: JSON.stringify({ id: Number(btn.dataset.kitDownload) }),
      credentials: 'same-origin', cache: 'no-store',
    });
  } catch (_) { show('stopped'); return; }
  if (r.status === 401) { show('locked'); return; }
  if (!r.ok) {
    let j = {};
    try { j = await r.json(); } catch (_) { /* empty body */ }
    toast('not handed over', j.message || ('HTTP ' + r.status));
    btn.disabled = false;
    return;
  }
  const named = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
  const file = named ? named[1] : 'recovery.gvkit';
  let blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = file;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  blob = null;
  const steps = btn.closest('[data-pending-project]');
  btn.hidden = true;
  $$('[data-kit-taken], [data-kit-stored]', steps).forEach(e => { e.hidden = false; });
  toast('kit downloaded', file + ' · it is the only copy of this project\'s key. store it before you confirm; it cannot be downloaded again.');
}

function unlockPage() {
  const form = $('[data-unlock-form]');
  if (!form) return;
  const err = $('[data-form-error]', form);
  const input = $('input[name=passphrase]', form);
  const button = $('button[type=submit]', form);
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    button.disabled = true;
    const passphrase = input.value;
    input.value = '';
    let r;
    let j = {};
    try {
      r = await fetch('/unlock', {
        method: 'POST', headers: HEADERS, body: JSON.stringify({ passphrase }), credentials: 'same-origin', cache: 'no-store',
      });
      try { j = await r.json(); } catch (_) { /* empty body */ }
    } catch (_) {
      err.textContent = 'gv-web is not answering';
      err.hidden = false;
      button.disabled = false;
      return;
    }
    if (r.ok) { location.replace('/projects'); return; }
    err.textContent = j.message || ('refused (HTTP ' + r.status + ')');
    err.hidden = false;
    button.disabled = false;
    input.focus();
  });
}

// A keyring for a login that has none: the passphrase, twice, sent once.
function createPage() {
  const form = $('[data-create-form]');
  if (!form) return;
  const err = $('[data-form-error]', form);
  const first = $('input[name=passphrase]', form);
  const again = $('input[name=again]', form);
  const button = $('button[type=submit]', form);
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    button.disabled = true;
    const body = JSON.stringify({ passphrase: first.value, again: again.value });
    first.value = '';
    again.value = '';
    let r;
    let j = {};
    try {
      r = await fetch('/keyring/create', {
        method: 'POST', headers: HEADERS, body, credentials: 'same-origin', cache: 'no-store',
      });
      try { j = await r.json(); } catch (_) { /* empty body */ }
    } catch (_) {
      err.textContent = 'gv-web is not answering';
      err.hidden = false;
      button.disabled = false;
      return;
    }
    if (r.ok) { location.replace('/keys'); return; }
    err.textContent = j.message || ('refused (HTTP ' + r.status + ')');
    err.hidden = false;
    button.disabled = false;
    first.focus();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  const body = document.body;

  document.addEventListener('click', ev => {
    const t = ev.target.closest('button, a');
    if (!t || t.disabled) return;
    if (t.matches('[data-theme-toggle]')) {
      const dark = !document.documentElement.classList.contains('dark');
      document.documentElement.classList.toggle('dark', dark);
      try { localStorage.setItem('gv-theme', dark ? 'dark' : 'light'); } catch (_) { /* no storage */ }
    }
  });

  if (body.dataset.page === 'unlock') { unlockPage(); return; }
  if (body.dataset.page === 'create') { createPage(); return; }
  if (!body.hasAttribute('data-app')) return;

  const seal = $('[data-seal-countdown]');
  let sealsIn = seal ? Number(seal.dataset.sealCountdown) : 0;
  const paintSeal = () => { if (seal) seal.textContent = clock(sealsIn); };
  ticker = setInterval(() => { sealsIn = Math.max(0, sealsIn - 1); paintSeal(); }, 1000);
  // Liveness only: a ping does not put off the idle seal.
  pinger = setInterval(async () => {
    try {
      const r = await fetch('/api/ping', { credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 401) { show('locked'); return; }
      const j = await r.json();
      sealsIn = j.seals_in;
      paintSeal();
    } catch (_) {
      show('stopped');
    }
  }, 5000);

  document.addEventListener('click', ev => {
    const t = ev.target.closest('button, a');
    if (!t || t.disabled) return;
    if (t.matches('[data-reveal]')) { ev.preventDefault(); reveal(t); }
    else if (t.matches('[data-copy]')) { ev.preventDefault(); copy(t); }
    else if (t.matches('[data-kit-download]')) { ev.preventDefault(); kitDownload(t); }
    else if (t.matches('[data-api]')) { ev.preventDefault(); action(t); }
    else if (t.matches('[data-confirm-api]')) {
      ev.preventDefault();
      stepUp(t.dataset.confirmApi, JSON.parse(t.dataset.body));
    }
    else if (t.matches('[data-open]')) { ev.preventDefault(); openModal(t.dataset.open); }
    else if (t.matches('[data-lock]')) {
      ev.preventDefault();
      api('/api/lock').then(() => show('locked'), () => show('locked'));
    }
    else if (t.matches('[data-close]') && !t.onclick) {
      const m = t.closest('[data-modal]');
      if (m) m.hidden = true;
    }
  });

  document.addEventListener('submit', async ev => {
    const f = ev.target;
    if (f.dataset.form) { ev.preventDefault(); submitForm(f); }
    else if (f.dataset.confirmForm) {
      ev.preventDefault();
      stepUp(f.dataset.confirmForm, Object.fromEntries(new FormData(f).entries()));
    }
    else if (f.hasAttribute('data-kit-form')) {
      ev.preventDefault();
      const file = $('input[type=file]', f).files[0];
      if (!file) return;
      if (file.size > 16 * 1024) { toast('not a kit', 'a kit is a small text file; this one is too large.'); return; }
      let kit = await file.text();
      f.reset();
      await stepUp('/api/key/add', { kit });
      kit = null;
    }
  });

  document.addEventListener('keydown', ev => {
    if (ev.key !== 'Escape') return;
    const open = $$('[data-modal]').find(m => !m.hidden);
    if (open) { const c = $('[data-close]', open); if (c) c.click(); }
  });
});
