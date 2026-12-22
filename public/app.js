/* ============================================================
   FinTrack — app.js  (v1.1, perbaikan bug)
   22 FITUR
   1  Cloud Sync (simulasi lokal)   12 Export / Import
   2  Enkripsi AES-GCM              13 Budget Planner
   3  Auto-lock                     14 Recurring Transaction
   4  Auto-bagi dana                15 Financial Analytics
   5  Inline edit                   16 Notifikasi & Reminder
   6  PWA                           17 Multi-wallet
   7  Theme & accent                18 Kategori Transaksi
   8  KIP-K                         19 Financial Calendar
   9  Heatmap                       20 Goal Milestone
   10 Wishlist                      21 Audit Log
   11 Hutang / Piutang              22 Search & Filter
   ============================================================ */
(function () {
'use strict';

/* ============================================================
   HELPER
   ============================================================ */
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const uid = () => {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
};
const pad = n => String(n).padStart(2, '0');
const iso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const todayISO = () => iso(new Date());
const parseISO = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
const IDR = n => new Intl.NumberFormat('id-ID', { style: 'currency', currency: 'IDR', maximumFractionDigits: 0 }).format(Math.round(Number(n) || 0));
const shortIDR = n => n >= 1e6 ? (n / 1e6).toFixed(1).replace('.0', '') + 'jt' : n >= 1e3 ? Math.round(n / 1e3) + 'rb' : String(Math.round(n));
const esc = s => String(s ?? '').replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const daysDiff = (a, b) => Math.round((parseISO(b) - parseISO(a)) / 86400000);

/* ============================================================
   VALIDASI DATA (untuk import, pull cloud, dan vault lama)
   ============================================================ */
const RX = {
  date:  /^\d{4}-\d{2}-\d{2}$/,
  month: /^\d{4}-\d{2}$/,
  color: /^#[0-9a-fA-F]{6}$/,
  id:    /^[A-Za-z0-9_-]{3,64}$/
};
const TX_TYPES   = ['income', 'expense', 'investment', 'transfer'];
const REC_TYPES  = ['income', 'expense', 'investment'];
const DEBT_TYPES = ['debt', 'receivable'];
const FREQS      = ['weekly', 'monthly'];
const MAX_AMT    = 1e13;

const str   = (v, n = 80) => String(v ?? '').slice(0, n);
const int   = v => { const n = Math.round(Number(v)); return Number.isFinite(n) ? clamp(n, -MAX_AMT, MAX_AMT) : 0; };
const money = v => Math.max(0, int(v));
const okDate  = v => (typeof v === 'string' && RX.date.test(v) && !Number.isNaN(parseISO(v).getTime())) ? v : '';
const okMonth = v => (typeof v === 'string' && RX.month.test(v)) ? v : '';
const okColor = v => RX.color.test(String(v)) ? String(v) : '#6366f1';
const list = (arr, fn) => (Array.isArray(arr) ? arr : []).map(x => {
  try { return x && typeof x === 'object' ? fn(x) : null; } catch { return null; }
}).filter(Boolean);

/* ============================================================
   ENKRIPSI LOKAL — AES-GCM (WebCrypto)
   ============================================================ */
const KDF_ITER   = 600000;   // setup baru dan setelah ganti PIN
const KDF_LEGACY = 120000;   // vault versi lama

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64e(buf) {
  const u = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(s);
}
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}
async function encryptData(obj, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { v: 1, alg: 'AES-GCM', iv: b64e(iv), ct: b64e(ct) };
}
async function decryptData(blob, key) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct));
  return JSON.parse(dec.decode(pt));
}

/* ============================================================
   PENYIMPANAN
   ============================================================ */
const META_KEY  = 'fintrack.meta';
const VAULT_KEY = 'fintrack.vault';
const CLOUD_KEY = 'fintrack.cloud';

let meta = {};
let state = null;
let vaultKey = null;
let lockPass = null;
let bound = false;

function loadMeta() {
  try { meta = JSON.parse(localStorage.getItem(META_KEY) || '{}'); } catch { meta = {}; }
  if (!meta || typeof meta !== 'object') meta = {};
  if (!meta.deviceSecret) meta.deviceSecret = b64e(crypto.getRandomValues(new Uint8Array(32)));
  if (!meta.salt) meta.salt = b64e(crypto.getRandomValues(new Uint8Array(16)));
  if (!meta.kdfIter) meta.kdfIter = localStorage.getItem(VAULT_KEY) ? KDF_LEGACY : KDF_ITER;
  meta.pinSet = !!meta.pinSet;
  meta.theme = meta.theme === 'light' ? 'light' : 'dark';
  meta.accent = okColor(meta.accent);
  meta.idleTimeout = clamp(Number(meta.idleTimeout) || 5, 1, 120);
  meta.fails = Number(meta.fails) || 0;
  meta.lockUntil = Number(meta.lockUntil) || 0;
  saveMeta();
}
function saveMeta() { localStorage.setItem(META_KEY, JSON.stringify(meta)); }

function defaultState() {
  const w = { id: uid(), name: 'Dompet Utama', initial: 0, color: '#6366f1', split: 100 };
  return {
    settings: { theme: meta.theme || 'dark', accent: meta.accent || '#6366f1' },
    wallets: [w],
    transactions: [],
    categories: {
      income: ['Gaji', 'Beasiswa', 'KIP-K', 'Freelance', 'Lainnya'],
      expense: ['Makan', 'Transport', 'Kos', 'Kuliah', 'Hiburan', 'Belanja', 'Kesehatan', 'Lainnya'],
      investment: ['Reksadana', 'Saham', 'Emas', 'Deposito'],
      transfer: ['Transfer']
    },
    wishlist: [],
    debts: [],
    budgets: [],
    recurring: [],
    goals: [],
    kipk: { amount: 0, disburseDate: '' },
    auditLog: [],
    sync: { lastSync: null, status: 'idle' }
  };
}

/* Membersihkan dan memvalidasi seluruh state. Data tidak valid dibuang atau diganti default. */
function migrate(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  const d = defaultState();
  const seen = new Set();
  const uniq = id => {
    let v = RX.id.test(String(id)) ? String(id) : uid();
    if (seen.has(v)) v = uid();
    seen.add(v);
    return v;
  };

  const wallets = list(s.wallets, w => ({
    id: uniq(w.id),
    name: str(w.name, 40) || 'Dompet',
    initial: int(w.initial ?? w.balance),
    color: okColor(w.color),
    split: clamp(int(w.split), 0, 100)
  }));
  if (!wallets.length) wallets.push(d.wallets[0]);

  const transactions = list(s.transactions, t => {
    if (!TX_TYPES.includes(t.type) || !okDate(t.date)) return null;
    const o = {
      id: uniq(t.id), type: t.type, amount: money(t.amount),
      category: str(t.category, 40) || 'Lainnya',
      walletId: str(t.walletId, 64), date: t.date,
      note: str(t.note, 200), createdAt: str(t.createdAt, 30) || new Date().toISOString()
    };
    if (t.type === 'transfer') o.toWalletId = str(t.toWalletId, 64);
    return o;
  });

  const catList = (a, def) => {
    const out = [];
    (Array.isArray(a) ? a : def).forEach(c => {
      const v = str(c, 40).trim();
      if (v && !out.includes(v) && out.length < 100) out.push(v);
    });
    return out.length ? out : def.slice();
  };
  const sc = s.categories && typeof s.categories === 'object' ? s.categories : {};
  const categories = {};
  TX_TYPES.forEach(k => { categories[k] = catList(sc[k], d.categories[k]); });

  const wishlist = list(s.wishlist, w => ({
    id: uniq(w.id), name: str(w.name, 60), target: money(w.target), saved: money(w.saved), deadline: okDate(w.deadline)
  })).filter(w => w.name);

  const debts = list(s.debts, x => {
    if (!DEBT_TYPES.includes(x.type)) return null;
    const amount = money(x.amount);
    return { id: uniq(x.id), type: x.type, name: str(x.name, 60) || '-', amount, paid: Math.min(money(x.paid), amount), due: okDate(x.due) };
  });

  const budgets = list(s.budgets, b => {
    const month = okMonth(b.month);
    return month ? { id: uniq(b.id), category: str(b.category, 40), limit: money(b.limit), month } : null;
  });

  const recurring = list(s.recurring, r => {
    const nextDate = okDate(r.nextDate);
    if (!nextDate || !REC_TYPES.includes(r.type) || !FREQS.includes(r.freq)) return null;
    return {
      id: uniq(r.id), name: str(r.name, 60) || '-', amount: money(r.amount), type: r.type,
      category: str(r.category, 40) || 'Lainnya', walletId: str(r.walletId, 64),
      freq: r.freq, nextDate, active: r.active !== false,
      anchorDay: clamp(int(r.anchorDay) || parseISO(nextDate).getDate(), 1, 31)
    };
  });

  const goals = list(s.goals, g => ({
    id: uniq(g.id), name: str(g.name, 60) || '-', target: money(g.target), saved: money(g.saved), deadline: okDate(g.deadline),
    milestones: list(g.milestones, m => ({ id: uniq(m.id), label: str(m.label, 30), amount: money(m.amount) }))
  }));

  const kp = s.kipk && typeof s.kipk === 'object' ? s.kipk : {};
  const auditLog = list(s.auditLog, a => ({ ts: str(a.ts, 30), action: str(a.action, 60), detail: str(a.detail, 200) })).slice(0, 250);
  const st = s.settings && typeof s.settings === 'object' ? s.settings : {};
  const sy = s.sync && typeof s.sync === 'object' ? s.sync : {};

  return {
    settings: { theme: st.theme === 'light' ? 'light' : 'dark', accent: okColor(st.accent) },
    wallets, transactions, categories, wishlist, debts, budgets, recurring, goals,
    kipk: { amount: money(kp.amount), disburseDate: okDate(kp.disburseDate) },
    auditLog,
    sync: { lastSync: sy.lastSync ? str(sy.lastSync, 30) : null, status: 'idle' }
  };
}

let saveTimer = null;
let savePending = false;
let saveFailed = false;
let saveChain = Promise.resolve();

function scheduleSave() {
  savePending = true;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(save, 250);
}
function save() {
  savePending = false;
  saveChain = saveChain.then(doSave, doSave);
  return saveChain;
}
async function doSave() {
  if (!vaultKey || !state) return;
  try {
    const blob = await encryptData(state, vaultKey);
    localStorage.setItem(VAULT_KEY, JSON.stringify(blob));
    saveFailed = false;
  } catch (e) {
    console.error('Gagal menyimpan vault', e);
    if (!saveFailed) toast('⚠️ Data gagal disimpan. Ekspor backup sekarang.');
    saveFailed = true;
  }
}

/* Ganti kunci (PIN baru atau hapus PIN). Urutan tulis dijaga supaya vault dan meta tidak pernah tidak cocok. */
async function rekey(newPass, pinSet) {
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(newPass, salt, KDF_ITER);
    const vaultBlob = await encryptData(state, key);

    let cloud = null;
    const rawCloud = localStorage.getItem(CLOUD_KEY);
    if (rawCloud && vaultKey) {
      try {
        const c = JSON.parse(rawCloud);
        cloud = { blob: await encryptData(await decryptData(c.blob, vaultKey), key), at: c.at };
      } catch { cloud = null; }
    }

    localStorage.setItem(VAULT_KEY, JSON.stringify(vaultBlob));
    if (cloud) { try { localStorage.setItem(CLOUD_KEY, JSON.stringify(cloud)); } catch { /* biarkan */ } }
    meta.salt = b64e(salt);
    meta.kdfIter = KDF_ITER;
    meta.pinSet = !!pinSet;
    saveMeta();

    vaultKey = key;
    lockPass = newPass;
    return true;
  } catch (e) {
    console.error('rekey gagal', e);
    return false;
  }
}

/* ============================================================
   AUDIT LOG (21)
   ============================================================ */
function logAudit(action, detail) {
  if (!state) return;
  state.auditLog.unshift({ ts: new Date().toISOString(), action, detail: detail || '' });
  if (state.auditLog.length > 250) state.auditLog.length = 250;
}

/* ============================================================
   UTIL KEUANGAN
   ============================================================ */
function netTx(walletId) {
  let n = 0;
  for (const t of state.transactions) {
    if (t.type === 'transfer') {
      if (t.walletId === walletId) n -= t.amount;
      if (t.toWalletId === walletId) n += t.amount;
    } else if (t.walletId === walletId) {
      n += t.type === 'income' ? t.amount : -t.amount;
    }
  }
  return n;
}
function walletBalance(w) { return (Number(w.initial) || 0) + netTx(w.id); }
function totalBalance() { return state.wallets.reduce((s, w) => s + walletBalance(w), 0); }
function kipkBalance() {
  return state.transactions.filter(t => t.category === 'KIP-K')
    .reduce((s, t) => s + (t.type === 'income' ? t.amount : -t.amount), 0);
}

/* ============================================================
   TOAST (dengan aksi "Urungkan")
   ============================================================ */
function toast(msg, actionLabel, onAction) {
  const el = $('#toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle('has-action', !!onAction);
  if (onAction) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = actionLabel || 'Urungkan';
    b.addEventListener('click', () => { onAction(); el.classList.remove('show'); });
    el.appendChild(b);
  }
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), onAction ? 6000 : 2200);
}

/* Hapus dengan opsi urungkan: simpan snapshot, jalankan, lalu tawarkan undo. */
function withUndo(label, fn) {
  const snap = JSON.stringify(state);
  fn();
  scheduleSave();
  renderAll();
  toast(label, 'Urungkan', () => {
    state = migrate(JSON.parse(snap));
    scheduleSave();
    renderAll();
  });
}

/* ============================================================
   TEMA & AKSEN (7)
   ============================================================ */
const ACCENTS = ['#6366f1', '#22c55e', '#f59e0b', '#ef4444', '#3b82f6', '#a855f7', '#ec4899', '#14b8a6'];

function applyTheme(theme, accent) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.setProperty('--accent', accent);
  const tc = document.querySelector('meta[name="theme-color"]');
  if (tc) tc.setAttribute('content', theme === 'dark' ? '#0f1117' : '#f4f6fb');
  meta.theme = theme; meta.accent = accent; saveMeta();
  if (state) { state.settings.theme = theme; state.settings.accent = accent; scheduleSave(); }
  const b = $('#btnTheme'); if (b) b.textContent = theme === 'dark' ? '🌙' : '☀️';
  $$('.accent-swatch').forEach(s => s.classList.toggle('active', s.dataset.accent === accent));
}
function toggleTheme() { applyTheme(meta.theme === 'dark' ? 'light' : 'dark', meta.accent); }

function renderAccentRow() {
  const row = $('#accentRow');
  if (!row) return;
  row.innerHTML = ACCENTS.map(c =>
    `<button type="button" class="accent-swatch${c === meta.accent ? ' active' : ''}" data-accent="${c}" style="background:${c}" title="${c}" aria-label="Warna aksen ${c}"></button>`
  ).join('');
}

/* ============================================================
   LOCK SCREEN (3)
   ============================================================ */
function showLock() {
  $('#app').classList.add('hidden');
  $('#lockScreen').classList.remove('hidden');
  $('#lockPin').value = '';
  $('#lockError').textContent = '';
  setTimeout(() => $('#lockPin').focus(), 100);
}
function hideLock() {
  $('#lockScreen').classList.add('hidden');
  $('#app').classList.remove('hidden');
}

async function unlockWith(pass) {
  try {
    const key = await deriveKey(pass, b64d(meta.salt), meta.kdfIter);
    const raw = localStorage.getItem(VAULT_KEY);
    state = raw ? migrate(await decryptData(JSON.parse(raw), key)) : defaultState();
    vaultKey = key;
    lockPass = pass;
    if (meta.kdfIter < KDF_ITER) await rekey(pass, meta.pinSet);   // naikkan kekuatan KDF diam-diam
    return true;
  } catch {
    state = null; vaultKey = null; lockPass = null;
    return false;
  }
}

/* Kosongkan semua data yang sudah dirender supaya tidak bisa dibaca dari DOM. */
function wipeDOM() {
  ['#recentTx', '#txList', '#walletList', '#splitRows', '#budgetList', '#goalList', '#wishList', '#debtList',
   '#recList', '#barsLegend', '#donutLegend', '#analyticsSummary', '#calGrid', '#calDayList', '#syncInfo',
   '#pwaStatus', '#auditList', '#reminderList', '#heatmap', '#txWallet', '#txToWallet', '#rWallet']
    .forEach(s => { const e = $(s); if (e) e.innerHTML = ''; });
  ['#statTotal', '#statIncome', '#statExpense', '#statInvest', '#kipkBalance']
    .forEach(s => { const e = $(s); if (e) e.textContent = 'Rp •••'; });
  ['#kipkAmount', '#kipkDate', '#fSearch', '#txNote', '#txAmount', '#splitAmount']
    .forEach(s => { const e = $(s); if (e) e.value = ''; });
  ['#chartBars', '#chartDonut'].forEach(s => { const c = $(s); if (c) { c.width = c.width; } });
  const cd = $('#kipkCountdown'); if (cd) cd.textContent = '—';
  const dt = $('#calDayTitle'); if (dt) dt.textContent = 'Jadwal';
  const ss = $('#syncStatusText'); if (ss) ss.textContent = 'Terkunci';
  $('#reminderPanel').classList.add('hidden');
  $('#reminderDot').classList.add('hidden');
}

async function lockNow() {
  if (!meta.pinSet) { toast('Set PIN dulu di Pengaturan.'); return; }
  if (!state) return;
  clearTimeout(saveTimer);
  await save();                       // simpan dulu perubahan yang tertunda
  state = null; vaultKey = null; lockPass = null;
  clearTimeout(idleTimer);
  wipeDOM();
  showLock();
}

/* idle auto-lock */
let idleTimer = null;
function resetIdle() {
  clearTimeout(idleTimer);
  if (!meta.pinSet || !state) return;
  idleTimer = setTimeout(() => { if (state) lockNow(); }, (meta.idleTimeout || 5) * 60000);
}
['mousemove', 'keydown', 'click', 'touchstart', 'scroll', 'input']
  .forEach(ev => document.addEventListener(ev, resetIdle, { passive: true }));

/* simpan sebelum tab disembunyikan, dan kunci jika tab tersembunyi terlalu lama */
let hiddenAt = 0;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    hiddenAt = Date.now();
    if (savePending) { clearTimeout(saveTimer); save(); }
    return;
  }
  if (state && meta.pinSet && hiddenAt && Date.now() - hiddenAt > (meta.idleTimeout || 5) * 60000) lockNow();
  hiddenAt = 0;
});

async function tryUnlock() {
  const err = $('#lockError');
  const btn = $('#lockUnlock');
  const wait = meta.lockUntil - Date.now();
  if (wait > 0) { err.textContent = `Terlalu banyak percobaan. Tunggu ${Math.ceil(wait / 1000)} detik.`; return; }

  const pin = $('#lockPin').value.trim();
  if (!pin) { err.textContent = 'Masukkan PIN.'; return; }

  btn.disabled = true;
  err.textContent = 'Memeriksa…';
  const ok = await unlockWith(pin);
  btn.disabled = false;

  if (ok) {
    meta.fails = 0; meta.lockUntil = 0; saveMeta();
    hideLock();
    startApp();
    toast('Vault terbuka 🔓');
  } else {
    meta.fails += 1;
    if (meta.fails >= 5) meta.lockUntil = Date.now() + Math.min(300000, 30000 * 2 ** (meta.fails - 5));
    saveMeta();
    $('#lockPin').value = '';
    err.textContent = 'PIN salah. Coba lagi.';
  }
}

function bindLock() {
  $('#lockUnlock').addEventListener('click', tryUnlock);
  $('#lockPin').addEventListener('keydown', e => { if (e.key === 'Enter') tryUnlock(); });
}

/* ============================================================
   BOOT
   ============================================================ */
async function boot() {
  loadMeta();
  applyTheme(meta.theme, meta.accent);
  renderAccentRow();
  initPWA();
  bindLock();

  if (meta.pinSet) { showLock(); return; }

  const ok = await unlockWith(meta.deviceSecret);
  if (!ok) {
    /* Vault tidak bisa dibaca: simpan salinannya, lalu mulai dari awal tanpa menimpanya. */
    const raw = localStorage.getItem(VAULT_KEY);
    if (raw) { try { localStorage.setItem(VAULT_KEY + '.corrupt.' + Date.now(), raw); } catch { /* penuh */ } }
    state = defaultState();
    vaultKey = await deriveKey(meta.deviceSecret, b64d(meta.salt), meta.kdfIter);
    lockPass = meta.deviceSecret;
    toast('Data lama tidak bisa dibaca. Salinannya disimpan terpisah.');
  }
  hideLock();
  startApp();
}

function setDateDefaults() {
  const t = $('#txDate'); if (t && !t.value) t.value = todayISO();
  const b = $('#bMonth'); if (b && !b.value) b.value = todayISO().slice(0, 7);
  const r = $('#rNext'); if (r && !r.value) r.value = todayISO();
}

function startApp() {
  if (!bound) { bindEvents(); bound = true; }
  setDateDefaults();
  processRecurring();
  renderAll();
  resetIdle();
  scheduleCloudStatus();
}

/* ============================================================
   PWA (6)
   ============================================================ */
let deferredPrompt = null;
const pwaInfo = { installed: false, sw: 'Belum dicek', prompt: false };

function initPWA() {
  pwaInfo.installed = window.matchMedia('(display-mode: standalone)').matches ||
    window.navigator.standalone === true;

  window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    deferredPrompt = e;
    pwaInfo.prompt = true;
    const b = $('#btnInstall');
    if (b) b.classList.remove('hidden');
  });

  window.addEventListener('appinstalled', () => {
    pwaInfo.installed = true;
    deferredPrompt = null;
    pwaInfo.prompt = false;
    const b = $('#btnInstall'); if (b) b.classList.add('hidden');
    toast('Aplikasi berhasil di-install 🎉');
    renderSettings();
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js')
      .then(reg => {
        pwaInfo.sw = 'Aktif';
        renderSettings();
        reg.addEventListener('updatefound', () => {
          const nw = reg.installing;
          if (!nw) return;
          nw.addEventListener('statechange', () => {
            if (nw.state === 'installed' && navigator.serviceWorker.controller) {
              toast('Versi baru siap. Muat ulang aplikasi untuk memakainya.');
            }
          });
        });
      })
      .catch(() => { pwaInfo.sw = 'sw.js tidak ditemukan'; renderSettings(); });
  } else {
    pwaInfo.sw = 'Tidak didukung browser';
  }
}

/* ============================================================
   CLOUD SYNC (1) — simulasi lokal (belum terhubung ke Apps Script)
   ============================================================ */
function cloudStatusText() {
  const s = state.sync;
  if (s.status === 'syncing') return 'Menyinkronkan…';
  if (s.lastSync) return 'Sync terakhir ' + new Date(s.lastSync).toLocaleString('id-ID', { dateStyle: 'short', timeStyle: 'short' });
  return 'Belum pernah sinkron';
}
function scheduleCloudStatus() {
  const el = $('#syncStatusText');
  if (el && state) el.textContent = cloudStatusText();
}

async function pushCloud() {
  if (!state || !vaultKey) return;
  state.sync.status = 'syncing';
  renderSettings();
  try {
    const blob = await encryptData(state, vaultKey);
    localStorage.setItem(CLOUD_KEY, JSON.stringify({ blob, at: new Date().toISOString() }));
    state.sync.lastSync = new Date().toISOString();
    logAudit('Cloud Push', 'Data dikirim ke cloud');
    toast('Push ke cloud berhasil ☁️');
  } catch (e) {
    console.error(e);
    toast('Push gagal. Penyimpanan penuh?');
  }
  state.sync.status = 'idle';
  await save();
  renderSettings();
  scheduleCloudStatus();
}

async function pullCloud() {
  if (!vaultKey) return;
  const raw = localStorage.getItem(CLOUD_KEY);
  if (!raw) { toast('Cloud masih kosong.'); return; }
  if (!confirm('Pull akan MENGGANTI semua data di perangkat ini dengan data cloud. Lanjutkan?')) return;
  try {
    const { blob } = JSON.parse(raw);
    const obj = await decryptData(blob, vaultKey);
    state = migrate(obj);
    state.sync.lastSync = new Date().toISOString();
    logAudit('Cloud Pull', 'Data diambil dari cloud');
    await save();
    renderAll();
    toast('Pull dari cloud berhasil ☁️');
  } catch {
    toast('Gagal membaca data cloud.');
  }
}

async function syncNow() {
  await pushCloud();
  toast('Sinkronisasi selesai ✅');
}

/* ============================================================
   RENDER — DASHBOARD
   ============================================================ */
function setIfIdle(sel, value) {
  const el = $(sel);
  if (el && document.activeElement !== el) el.value = value;
}

function renderDashboard() {
  $('#statTotal').textContent = IDR(totalBalance());

  const mk = todayISO().slice(0, 7);
  const inMonth = state.transactions.filter(t => t.date.slice(0, 7) === mk);
  const sum = type => inMonth.filter(t => t.type === type).reduce((s, t) => s + t.amount, 0);
  $('#statIncome').textContent = IDR(sum('income'));
  $('#statExpense').textContent = IDR(sum('expense'));
  $('#statInvest').textContent = IDR(sum('investment'));

  /* KIP-K (8) */
  const k = state.kipk;
  $('#kipkBalance').textContent = IDR(kipkBalance());
  setIfIdle('#kipkAmount', k.amount || '');
  setIfIdle('#kipkDate', k.disburseDate || '');
  if (k.disburseDate) {
    const diff = daysDiff(todayISO(), k.disburseDate);
    if (diff > 0) $('#kipkCountdown').textContent = `${diff} hari lagi · ${k.disburseDate}`;
    else if (diff === 0) $('#kipkCountdown').textContent = `Hari ini · ${k.disburseDate}`;
    else $('#kipkCountdown').textContent = `Sudah lewat ${Math.abs(diff)} hari`;
    $('#kipkStatus').textContent = diff >= 0 ? 'Aktif' : 'Selesai';
  } else {
    $('#kipkCountdown').textContent = 'Belum diatur';
    $('#kipkStatus').textContent = 'Nonaktif';
  }

  renderHeatmap();
  renderRecentTx();
}

/* ---------- Heatmap (9) ---------- */
function renderHeatmap() {
  const el = $('#heatmap');
  if (!el) return;
  const counts = {};
  for (const t of state.transactions) {
    if (t.type === 'transfer') continue;
    counts[t.date] = (counts[t.date] || 0) + 1;
  }
  const max = Math.max(1, ...Object.values(counts));

  const end = new Date();
  end.setHours(0, 0, 0, 0);
  const start = new Date(end);
  start.setDate(start.getDate() - 89);
  while (start.getDay() !== 0) start.setDate(start.getDate() - 1);

  let html = '';
  const cur = new Date(start);
  while (cur <= end) {
    const key = iso(cur);
    const c = counts[key] || 0;
    const lvl = c === 0 ? 0 : c <= max * 0.25 ? 1 : c <= max * 0.5 ? 2 : c <= max * 0.75 ? 3 : 4;
    html += `<i class="hm l${lvl}" title="${key} · ${c} transaksi"></i>`;
    cur.setDate(cur.getDate() + 1);
  }
  el.innerHTML = html;
}

function sortedTx(arr) {
  return [...arr].sort((a, b) => b.date.localeCompare(a.date) || String(b.createdAt).localeCompare(String(a.createdAt)));
}

function renderRecentTx() {
  const el = $('#recentTx');
  const items = sortedTx(state.transactions).slice(0, 8);
  if (!items.length) { el.innerHTML = '<p class="empty">Belum ada transaksi.</p>'; return; }
  el.innerHTML = items.map(t => {
    const w = state.wallets.find(x => x.id === t.walletId);
    const cls = t.type === 'income' ? 'in' : t.type === 'expense' ? 'out' : 'inv';
    const sign = t.type === 'income' ? '+' : t.type === 'transfer' ? '' : '-';
    return `<div class="row">
      <div class="row-main">
        <span class="tx-cat">${esc(t.category)}</span>
        <span class="tx-note">${esc(t.note || '-')} · ${w ? esc(w.name) : '-'} · ${esc(t.date)}</span>
      </div>
      <div class="row-side"><span class="stat-value ${cls}" style="font-size:14px">${sign}${IDR(t.amount)}</span></div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — TRANSAKSI (22 Search & Filter)
   ============================================================ */
function filteredTransactions() {
  const q = ($('#fSearch').value || '').toLowerCase().trim();
  const type = $('#fType').value;
  const cat = $('#fCategory').value;
  const from = $('#fFrom').value;
  const to = $('#fTo').value;
  const min = Number($('#fMin').value) || 0;
  const maxV = Number($('#fMax').value) || Infinity;

  return sortedTx(state.transactions.filter(t => {
    if (type && t.type !== type) return false;
    if (cat && t.category !== cat) return false;
    if (from && t.date < from) return false;
    if (to && t.date > to) return false;
    if (t.amount < min || t.amount > maxV) return false;
    if (q && !((t.note || '') + ' ' + t.category).toLowerCase().includes(q)) return false;
    return true;
  }));
}

function renderTransactions() {
  const el = $('#txList');
  const items = filteredTransactions();
  if (!items.length) { el.innerHTML = '<p class="empty">Tidak ada transaksi yang cocok.</p>'; return; }
  el.innerHTML = items.map(t => {
    const w = state.wallets.find(x => x.id === t.walletId);
    const w2 = state.wallets.find(x => x.id === t.toWalletId);
    const cls = t.type === 'income' ? 'in' : t.type === 'expense' ? 'out' : 'inv';
    const target = t.type === 'transfer' && w2 ? ` → ${esc(w2.name)}` : '';
    return `<div class="row">
      <div class="row-main">
        <span class="tx-cat">${esc(t.category)}</span>
        <span class="tx-note">${esc(t.note || '-')} · ${w ? esc(w.name) : '-'}${target} · ${esc(t.date)}</span>
      </div>
      <div class="row-side">
        <input class="inline-num ${cls}" type="number" min="1" value="${esc(t.amount)}" data-tx-amount="${esc(t.id)}" title="Edit nominal" aria-label="Nominal transaksi" />
        <button type="button" class="icon-btn danger" data-del-tx="${esc(t.id)}" aria-label="Hapus transaksi">✕</button>
      </div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — DOMPET (17 Multi-wallet, 4 Auto-bagi, 5 Inline edit)
   ============================================================ */
function renderWallets() {
  const el = $('#walletList');
  if (!state.wallets.length) {
    el.innerHTML = '<p class="empty">Belum ada dompet.</p>';
  } else {
    el.innerHTML = state.wallets.map(w => `
      <div class="row">
        <div class="row-main">
          <span class="tx-cat"><span class="dotcolor" style="background:${esc(w.color)}"></span>${esc(w.name)}</span>
          <span class="tx-note">Saldo awal ${IDR(w.initial)}</span>
        </div>
        <div class="row-side">
          <input class="inline-num" type="number" value="${esc(walletBalance(w))}" data-wallet-bal="${esc(w.id)}" title="Edit saldo langsung" aria-label="Saldo dompet" />
          <button type="button" class="icon-btn danger" data-del-wallet="${esc(w.id)}" aria-label="Hapus dompet">✕</button>
        </div>
      </div>`).join('');
  }
  renderSplitRows();
  fillWalletSelects();
}

function renderSplitRows() {
  const el = $('#splitRows');
  if (!el) return;
  el.innerHTML = state.wallets.map(w => `
    <div class="row">
      <div class="row-main"><span class="tx-cat"><span class="dotcolor" style="background:${esc(w.color)}"></span>${esc(w.name)}</span></div>
      <div class="row-side">
        <input class="inline-num" type="number" min="0" max="100" value="${esc(w.split || 0)}" data-wallet-split="${esc(w.id)}" aria-label="Persen ${esc(w.name)}" /> %
      </div>
    </div>`).join('');
  updateSplitTotal();
}

function updateSplitTotal() {
  const total = state.wallets.reduce((s, w) => s + (Number(w.split) || 0), 0);
  const el = $('#splitTotal');
  if (el) {
    el.textContent = total + '%';
    el.style.color = total === 100 ? 'var(--green)' : 'var(--amber)';
  }
}

function applySplit() {
  const amount = Math.round(Number($('#splitAmount').value) || 0);
  if (amount <= 0) { toast('Masukkan total dana.'); return; }
  const total = state.wallets.reduce((s, w) => s + (Number(w.split) || 0), 0);
  if (total === 0) { toast('Atur persentase dulu.'); return; }

  /* bagi dalam rupiah bulat; sisa pembulatan masuk ke dompet pertama yang kebagian */
  const parts = state.wallets.map(w => Math.floor(amount * ((Number(w.split) || 0) / total)));
  const rest = amount - parts.reduce((a, b) => a + b, 0);
  const first = state.wallets.findIndex(w => (Number(w.split) || 0) > 0);
  if (first >= 0) parts[first] += rest;
  state.wallets.forEach((w, i) => { w.initial = (Number(w.initial) || 0) + parts[i]; });

  logAudit('Auto-bagi dana', `${IDR(amount)} dibagi ke ${state.wallets.length} dompet`);
  scheduleSave();
  $('#splitAmount').value = '';
  renderAll();
  toast('Dana berhasil didistribusikan 💰');
}

/* ============================================================
   RENDER — ANGGARAN (13)
   ============================================================ */
function renderBudgets() {
  const el = $('#budgetList');
  if (!state.budgets.length) { el.innerHTML = '<p class="empty">Belum ada anggaran.</p>'; return; }

  el.innerHTML = state.budgets.map(b => {
    const spent = state.transactions
      .filter(t => t.type === 'expense' && t.category === b.category && t.date.slice(0, 7) === b.month)
      .reduce((s, t) => s + t.amount, 0);
    const pct = b.limit > 0 ? clamp((spent / b.limit) * 100, 0, 100) : 0;
    const over = spent > b.limit;
    return `<div class="row" style="flex-direction:column;align-items:stretch;gap:4px">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <div class="row-main">
          <span class="tx-cat">${esc(b.category)}</span>
          <span class="tx-note">${esc(b.month)} · terpakai ${IDR(spent)} dari ${IDR(b.limit)}</span>
        </div>
        <div class="row-side">
          <span class="badge" style="background:${over ? 'rgba(239,68,68,.15)' : 'rgba(34,197,94,.15)'};color:${over ? 'var(--red)' : 'var(--green)'};border-color:${over ? 'rgba(239,68,68,.3)' : 'rgba(34,197,94,.3)'}">${over ? 'Over' : Math.round(pct) + '%'}</span>
          <button type="button" class="icon-btn danger" data-del-budget="${esc(b.id)}" aria-label="Hapus anggaran">✕</button>
        </div>
      </div>
      <div class="progress ${over ? 'warn' : ''}"><i style="width:${pct}%"></i></div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — GOAL + MILESTONE (20)
   ============================================================ */
function renderGoals() {
  const el = $('#goalList');
  if (!state.goals.length) { el.innerHTML = '<p class="empty">Belum ada target tabungan.</p>'; return; }

  el.innerHTML = state.goals.map(g => {
    const pct = g.target > 0 ? clamp((g.saved / g.target) * 100, 0, 100) : 0;
    const ms = (g.milestones || []).map(m => {
      const done = g.saved >= m.amount;
      return `<span class="chip ${done ? 'done' : ''}">${done ? '✓' : '○'} ${esc(m.label)} · ${shortIDR(m.amount)}</span>`;
    }).join('');
    const dl = g.deadline ? ` · deadline ${esc(g.deadline)}` : '';
    return `<div class="row" style="flex-direction:column;align-items:stretch;gap:4px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <div class="row-main">
          <span class="tx-cat">${esc(g.name)}</span>
          <span class="tx-note">${IDR(g.saved)} / ${IDR(g.target)}${dl}</span>
        </div>
        <div class="row-side">
          <input class="inline-num" type="number" min="0" value="${esc(g.saved)}" data-goal-saved="${esc(g.id)}" title="Edit terkumpul" aria-label="Terkumpul" />
          <button type="button" class="icon-btn danger" data-del-goal="${esc(g.id)}" aria-label="Hapus target">✕</button>
        </div>
      </div>
      <div class="progress"><i style="width:${pct}%"></i></div>
      <div class="milestones">${ms || '<span class="chip">Belum ada milestone</span>'}</div>
      <div class="milestones">
        <input class="inline-num" style="width:100px" type="number" min="1" placeholder="Nominal" data-ms-amount="${esc(g.id)}" aria-label="Nominal milestone" />
        <input style="width:130px" placeholder="Label milestone" data-ms-label="${esc(g.id)}" aria-label="Label milestone" />
        <button type="button" class="btn" data-add-ms="${esc(g.id)}">+ Milestone</button>
      </div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — WISHLIST (10)
   ============================================================ */
function renderWishlist() {
  const el = $('#wishList');
  if (!state.wishlist.length) { el.innerHTML = '<p class="empty">Wishlist masih kosong.</p>'; return; }

  el.innerHTML = state.wishlist.map(w => {
    const pct = w.target > 0 ? clamp((w.saved / w.target) * 100, 0, 100) : 0;
    const dl = w.deadline ? ` · target ${esc(w.deadline)}` : '';
    return `<div class="row" style="flex-direction:column;align-items:stretch;gap:4px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <div class="row-main">
          <span class="tx-cat">${esc(w.name)}</span>
          <span class="tx-note">${IDR(w.saved)} / ${IDR(w.target)} · ${Math.round(pct)}%${dl}</span>
        </div>
        <div class="row-side">
          <input class="inline-num" type="number" min="0" value="${esc(w.saved)}" data-wish-saved="${esc(w.id)}" title="Edit terkumpul" aria-label="Terkumpul" />
          <button type="button" class="icon-btn danger" data-del-wish="${esc(w.id)}" aria-label="Hapus wishlist">✕</button>
        </div>
      </div>
      <div class="progress"><i style="width:${pct}%"></i></div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — HUTANG / PIUTANG (11)
   ============================================================ */
function renderDebts() {
  const el = $('#debtList');
  if (!state.debts.length) { el.innerHTML = '<p class="empty">Belum ada catatan hutang/piutang.</p>'; return; }

  el.innerHTML = state.debts.map(d => {
    const sisa = Math.max(0, d.amount - d.paid);
    const lunas = d.paid >= d.amount;
    const pct = d.amount > 0 ? clamp((d.paid / d.amount) * 100, 0, 100) : 0;
    const label = d.type === 'debt' ? 'Hutang' : 'Piutang';
    return `<div class="row" style="flex-direction:column;align-items:stretch;gap:4px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <div class="row-main">
          <span class="tx-cat">${esc(d.name)} <span class="chip" style="margin-left:4px">${label}</span></span>
          <span class="tx-note">Sisa ${IDR(sisa)} · ${d.due ? 'jatuh tempo ' + esc(d.due) : 'tanpa jatuh tempo'}</span>
        </div>
        <div class="row-side">
          <span class="badge" style="background:${lunas ? 'rgba(34,197,94,.15)' : 'rgba(245,158,11,.15)'};color:${lunas ? 'var(--green)' : 'var(--amber)'};border-color:${lunas ? 'rgba(34,197,94,.3)' : 'rgba(245,158,11,.3)'}">${lunas ? 'Lunas' : 'Belum'}</span>
          <button type="button" class="icon-btn danger" data-del-debt="${esc(d.id)}" aria-label="Hapus catatan">✕</button>
        </div>
      </div>
      <div class="progress ${lunas ? '' : 'warn'}"><i style="width:${pct}%"></i></div>
      <div class="form-grid" style="margin:0">
        <input type="number" placeholder="Jumlah bayar" min="1" data-pay-input="${esc(d.id)}" aria-label="Jumlah bayar" />
        <button type="button" class="btn" data-pay-debt="${esc(d.id)}">Bayar</button>
      </div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — RECURRING (14)
   ============================================================ */
function renderRecurring() {
  const el = $('#recList');
  if (!state.recurring.length) { el.innerHTML = '<p class="empty">Belum ada transaksi rutin.</p>'; return; }

  el.innerHTML = state.recurring.map(r => {
    const w = state.wallets.find(x => x.id === r.walletId);
    const cls = r.type === 'income' ? 'in' : r.type === 'expense' ? 'out' : 'inv';
    return `<div class="row">
      <div class="row-main">
        <span class="tx-cat">${esc(r.name)} <span class="chip">${r.freq === 'weekly' ? 'Mingguan' : 'Bulanan'}</span></span>
        <span class="tx-note">${esc(r.category)} · ${w ? esc(w.name) : '-'} · berikutnya ${esc(r.nextDate)}</span>
      </div>
      <div class="row-side">
        <span class="stat-value ${cls}" style="font-size:13px">${IDR(r.amount)}</span>
        <button type="button" class="icon-btn" data-toggle-rec="${esc(r.id)}" title="Aktif / nonaktif" aria-label="Aktifkan atau jeda">${r.active ? '⏸' : '▶'}</button>
        <button type="button" class="icon-btn danger" data-del-rec="${esc(r.id)}" aria-label="Hapus transaksi rutin">✕</button>
      </div>
    </div>`;
  }).join('');
}

/* Tanggal berikutnya. Bulanan memakai anchorDay agar tanggal 31 tidak bergeser. */
function nextRecurDate(r) {
  const d = parseISO(r.nextDate);
  if (r.freq === 'weekly') { d.setDate(d.getDate() + 7); return iso(d); }
  const anchor = r.anchorDay || d.getDate();
  const y = d.getFullYear();
  const m = d.getMonth() + 1;                         // indeks bulan berikutnya
  const last = new Date(y, m + 1, 0).getDate();       // hari terakhir bulan itu
  return iso(new Date(y, m, Math.min(anchor, last)));
}

function processRecurring() {
  if (!state) return;
  const today = todayISO();
  const ids = new Set(state.transactions.map(t => t.id));
  let changed = false;

  for (const r of state.recurring) {
    if (!r.active) continue;
    if (!r.anchorDay) r.anchorDay = parseISO(r.nextDate).getDate();
    let guard = 0;
    while (r.nextDate && r.nextDate <= today && guard++ < 400) {
      const id = `rec_${r.id}_${r.nextDate}`;          // id tetap: dua perangkat tidak membuat transaksi ganda
      if (!ids.has(id)) {
        state.transactions.push({
          id, type: r.type, amount: money(r.amount), category: r.category, walletId: r.walletId,
          note: `[Rutin] ${r.name}`, date: r.nextDate, createdAt: new Date().toISOString()
        });
        ids.add(id);
      }
      r.nextDate = nextRecurDate(r);
      changed = true;
    }
  }
  if (changed) {
    logAudit('Recurring', 'Transaksi rutin dijalankan otomatis');
    scheduleSave();
  }
}

/* ============================================================
   RENDER — ANALITIK (15)
   ============================================================ */
function lastMonths(n) {
  const out = [];
  const d = new Date();
  for (let i = n - 1; i >= 0; i--) {
    const m = new Date(d.getFullYear(), d.getMonth() - i, 1);
    out.push({ key: iso(m).slice(0, 7), label: m.toLocaleDateString('id-ID', { month: 'short' }) });
  }
  return out;
}

const CHART_COLORS = ['#6366f1', '#22c55e', '#f59e0b', '#ef4444', '#3b82f6', '#a855f7', '#ec4899', '#14b8a6', '#f97316'];

function renderAnalytics() {
  const canvas = $('#chartBars');
  if (!canvas) return;

  const months = lastMonths(6);
  const incData = [], expData = [];
  months.forEach(m => {
    const txs = state.transactions.filter(t => t.date.slice(0, 7) === m.key);
    incData.push(txs.filter(t => t.type === 'income').reduce((s, t) => s + t.amount, 0));
    expData.push(txs.filter(t => t.type === 'expense').reduce((s, t) => s + t.amount, 0));
  });

  drawBars(canvas, months.map(m => m.label), [
    { name: 'Pemasukan', color: '#22c55e', data: incData },
    { name: 'Pengeluaran', color: '#ef4444', data: expData }
  ]);
  $('#barsLegend').innerHTML =
    `<span><i style="background:#22c55e"></i>Pemasukan</span><span><i style="background:#ef4444"></i>Pengeluaran</span>`;

  const mk = todayISO().slice(0, 7);
  const byCat = {};
  state.transactions
    .filter(t => t.type === 'expense' && t.date.slice(0, 7) === mk)
    .forEach(t => { byCat[t.category] = (byCat[t.category] || 0) + t.amount; });

  const data = Object.entries(byCat).sort((a, b) => b[1] - a[1])
    .map(([k, v], i) => ({ label: k, value: v, color: CHART_COLORS[i % CHART_COLORS.length] }));

  drawDonut($('#chartDonut'), data);
  $('#donutLegend').innerHTML = data.length
    ? data.map(d => `<span><i style="background:${d.color}"></i>${esc(d.label)} · ${IDR(d.value)}</span>`).join('')
    : '<span class="muted">Belum ada pengeluaran bulan ini.</span>';

  const totalInc = incData.reduce((a, b) => a + b, 0);
  const totalExp = expData.reduce((a, b) => a + b, 0);
  const savingsRate = totalInc > 0 ? ((totalInc - totalExp) / totalInc) * 100 : 0;
  const avgExp = totalExp / 6;

  $('#analyticsSummary').innerHTML = `
    <div class="row"><div class="row-main"><span class="tx-cat">Total Pemasukan (6 bulan)</span></div><div class="row-side"><b class="stat-value in" style="font-size:14px">${IDR(totalInc)}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Total Pengeluaran (6 bulan)</span></div><div class="row-side"><b class="stat-value out" style="font-size:14px">${IDR(totalExp)}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Rata-rata Pengeluaran / bulan</span></div><div class="row-side"><b class="stat-value" style="font-size:14px">${IDR(avgExp)}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Rasio Tabungan</span><span class="tx-note">semakin tinggi semakin baik</span></div><div class="row-side"><b class="stat-value" style="font-size:14px;color:${savingsRate >= 20 ? 'var(--green)' : 'var(--amber)'}">${savingsRate.toFixed(1)}%</b></div></div>
  `;
}

function setupCanvas(canvas, h) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || canvas.parentElement.clientWidth || 600;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  canvas.style.height = h + 'px';
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  return { ctx, w, h };
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || '#888';
}

function drawBars(canvas, labels, series) {
  const { ctx, w, h } = setupCanvas(canvas, 260);
  const padL = 44, padR = 12, padT = 14, padB = 30;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const maxV = Math.max(1, ...series.flatMap(s => s.data));
  const gridColor = cssVar('--border');
  const textColor = cssVar('--muted');

  ctx.strokeStyle = gridColor;
  ctx.fillStyle = textColor;
  ctx.font = '11px system-ui, sans-serif';
  ctx.lineWidth = 1;

  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    const val = maxV - (maxV / 4) * i;
    ctx.fillText(shortIDR(val), 4, y + 3);
  }

  const groupW = plotW / labels.length;
  const barW = Math.min(16, groupW / (series.length + 1));

  labels.forEach((lab, i) => {
    const gx = padL + groupW * i + groupW / 2;
    series.forEach((s, si) => {
      const v = s.data[i] || 0;
      const bh = (v / maxV) * plotH;
      const x = gx - (series.length * barW) / 2 + si * barW;
      ctx.fillStyle = s.color;
      ctx.beginPath();
      const r = Math.min(4, barW / 2);
      const y = padT + plotH - bh;
      ctx.moveTo(x, y + r);
      ctx.arcTo(x, y, x + barW, y, r);
      ctx.arcTo(x + barW, y, x + barW, y + bh, r);
      ctx.lineTo(x + barW, padT + plotH);
      ctx.lineTo(x, padT + plotH);
      ctx.closePath();
      ctx.fill();
    });
    ctx.fillStyle = textColor;
    ctx.textAlign = 'center';
    ctx.fillText(lab, gx, h - 10);
    ctx.textAlign = 'left';
  });
}

function drawDonut(canvas, data) {
  const { ctx, w, h } = setupCanvas(canvas, 260);
  const cx = w / 2, cy = h / 2, r = Math.min(w, h) / 2 - 24;

  const total = data.reduce((s, d) => s + d.value, 0);
  if (!total) {
    ctx.fillStyle = cssVar('--muted');
    ctx.font = '13px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Belum ada data pengeluaran bulan ini', cx, cy);
    return;
  }

  let a = -Math.PI / 2;
  data.forEach(d => {
    const ang = (d.value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, r, a, a + ang);
    ctx.closePath();
    ctx.fillStyle = d.color;
    ctx.fill();
    a += ang;
  });

  ctx.beginPath();
  ctx.arc(cx, cy, r * 0.62, 0, Math.PI * 2);
  ctx.fillStyle = cssVar('--surface');
  ctx.fill();

  ctx.fillStyle = cssVar('--text');
  ctx.font = 'bold 15px system-ui, sans-serif';
  ctx.textAlign = 'center';
  ctx.fillText(shortIDR(total), cx, cy + 2);
  ctx.fillStyle = cssVar('--muted');
  ctx.font = '11px system-ui, sans-serif';
  ctx.fillText('Total', cx, cy + 18);
  ctx.textAlign = 'left';
}

/* ============================================================
   RENDER — KALENDER (19)
   ============================================================ */
let calMonth = new Date();
calMonth.setDate(1);
let calSelected = todayISO();

function eventsFor(dateStr) {
  const out = [];

  state.transactions
    .filter(t => t.date === dateStr)
    .forEach(t => out.push({
      label: `${t.type === 'income' ? '+' : t.type === 'transfer' ? '⇄' : '-'} ${t.category} · ${IDR(t.amount)}`,
      note: t.note || '', kind: t.type
    }));

  state.recurring
    .filter(r => r.active && r.nextDate === dateStr)
    .forEach(r => out.push({ label: `🔁 Rutin: ${r.name} · ${IDR(r.amount)}`, note: '', kind: 'recurring' }));

  state.debts
    .filter(d => d.due === dateStr && d.paid < d.amount)
    .forEach(d => out.push({ label: `💳 ${d.type === 'debt' ? 'Bayar hutang' : 'Tagih piutang'}: ${d.name}`, note: '', kind: 'debt' }));

  state.wishlist
    .filter(w => w.deadline === dateStr)
    .forEach(w => out.push({ label: `🛍️ Target wishlist: ${w.name}`, note: '', kind: 'wish' }));

  state.goals
    .filter(g => g.deadline === dateStr)
    .forEach(g => out.push({ label: `🎯 Deadline target: ${g.name}`, note: '', kind: 'goal' }));

  if (state.kipk.disburseDate === dateStr) {
    out.push({ label: `🎓 Pencairan KIP-K · ${IDR(state.kipk.amount)}`, note: '', kind: 'kipk' });
  }
  return out;
}

function renderCalendar() {
  const y = calMonth.getFullYear();
  const m = calMonth.getMonth();

  $('#calTitle').textContent = calMonth.toLocaleDateString('id-ID', { month: 'long', year: 'numeric' });

  const startDay = new Date(y, m, 1).getDay();
  const daysInMonth = new Date(y, m + 1, 0).getDate();
  const today = todayISO();

  const byDate = {};
  state.transactions.forEach(t => { (byDate[t.date] = byDate[t.date] || []).push(t); });

  let html = '';
  ['Min', 'Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab'].forEach(d => { html += `<div class="cal-dow">${d}</div>`; });
  for (let i = 0; i < startDay; i++) html += '<div class="cal-cell empty"></div>';

  for (let d = 1; d <= daysInMonth; d++) {
    const key = `${y}-${pad(m + 1)}-${pad(d)}`;
    const txs = byDate[key] || [];
    const inc = txs.filter(t => t.type === 'income').reduce((s, t) => s + t.amount, 0);
    const exp = txs.filter(t => t.type === 'expense').reduce((s, t) => s + t.amount, 0);
    const classes = ['cal-cell'];
    if (key === today) classes.push('today');
    if (key === calSelected) classes.push('selected');
    if (txs.length) classes.push('has');

    html += `<div class="${classes.join(' ')}" data-cal-day="${key}" role="button" tabindex="0" aria-label="Tanggal ${d}">
      <span class="cal-num">${d}</span>
      ${txs.length ? `<span class="cal-dots">${'•'.repeat(Math.min(txs.length, 3))}</span>` : ''}
      ${inc ? `<span class="cal-inc">+${shortIDR(inc)}</span>` : ''}
      ${exp ? `<span class="cal-exp">-${shortIDR(exp)}</span>` : ''}
    </div>`;
  }

  $('#calGrid').innerHTML = html;
  renderCalendarDay();
}

function renderCalendarDay() {
  const events = eventsFor(calSelected);
  $('#calDayTitle').textContent = 'Jadwal ' + calSelected;
  const el = $('#calDayList');
  if (!events.length) { el.innerHTML = '<p class="empty">Tidak ada aktivitas pada tanggal ini.</p>'; return; }

  el.innerHTML = events.map(e => {
    const color = e.kind === 'income' ? 'var(--green)' : e.kind === 'expense' ? 'var(--red)' : 'var(--blue)';
    return `<div class="row">
      <div class="row-main">
        <span class="tx-cat" style="color:${color}">${esc(e.label)}</span>
        ${e.note ? `<span class="tx-note">${esc(e.note)}</span>` : ''}
      </div>
    </div>`;
  }).join('');
}

/* ============================================================
   RENDER — PENGATURAN
   ============================================================ */
function renderSettings() {
  if (!state) return;

  const s = state.sync;
  const cloudRaw = localStorage.getItem(CLOUD_KEY);
  let cloudInfo = 'Kosong';
  if (cloudRaw) {
    try {
      const c = JSON.parse(cloudRaw);
      cloudInfo = new Date(c.at).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' });
    } catch { cloudInfo = 'Rusak'; }
  }

  $('#syncInfo').innerHTML = `
    <div class="row"><div class="row-main"><span class="tx-cat">Mode</span><span class="tx-note">Cloud masih simulasi di perangkat ini</span></div><div class="row-side"><b>Lokal</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Status</span></div><div class="row-side"><b>${s.status === 'syncing' ? '⏳ Syncing' : '✓ Idle'}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Sinkronisasi terakhir</span></div><div class="row-side"><b>${s.lastSync ? esc(new Date(s.lastSync).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' })) : 'Belum pernah'}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Data di cloud</span></div><div class="row-side"><b>${esc(cloudInfo)}</b></div></div>
  `;

  $('#pwaStatus').innerHTML = `
    <div class="row"><div class="row-main"><span class="tx-cat">Mode aplikasi</span></div><div class="row-side"><b>${pwaInfo.installed ? 'Terinstall (standalone)' : 'Browser'}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Install prompt</span></div><div class="row-side"><b>${pwaInfo.prompt ? 'Tersedia' : 'Tidak tersedia'}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Service Worker</span></div><div class="row-side"><b>${esc(pwaInfo.sw)}</b></div></div>
    <div class="row"><div class="row-main"><span class="tx-cat">Manifest</span></div><div class="row-side"><b>${document.querySelector('link[rel="manifest"]') ? 'Terpasang' : 'Tidak ada'}</b></div></div>
  `;

  const el = $('#auditList');
  if (!state.auditLog.length) {
    el.innerHTML = '<p class="empty">Belum ada aktivitas tercatat.</p>';
  } else {
    el.innerHTML = state.auditLog.slice(0, 50).map(a => {
      const when = new Date(a.ts);
      return `<div class="row">
        <div class="row-main">
          <span class="tx-cat">${esc(a.action)}</span>
          <span class="tx-note">${esc(a.detail)}</span>
        </div>
        <div class="row-side"><span class="tx-note">${Number.isNaN(when.getTime()) ? '' : esc(when.toLocaleString('id-ID', { dateStyle: 'short', timeStyle: 'short' }))}</span></div>
      </div>`;
    }).join('');
  }

  setIfIdle('#idleTimeout', meta.idleTimeout || 5);
}

/* ============================================================
   RENDER — SEMUA
   ============================================================ */
function renderAll() {
  if (!state) return;
  renderDashboard();
  renderFilterOptions();
  renderTransactions();
  renderWallets();
  renderBudgets();
  renderGoals();
  renderWishlist();
  renderDebts();
  renderRecurring();
  renderAnalytics();
  renderCalendar();
  renderSettings();
  renderReminders();
  scheduleCloudStatus();
}

function renderFilterOptions() {
  const allCats = new Set();
  Object.values(state.categories).flat().forEach(c => allCats.add(c));
  state.transactions.forEach(t => allCats.add(t.category));

  const sel = $('#fCategory');
  const cur = sel.value;
  sel.innerHTML = '<option value="">Semua kategori</option>' +
    [...allCats].sort().map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  sel.value = cur;

  updateTxCategoryOptions();

  const bsel = $('#bCategory');
  const bcur = bsel.value;
  bsel.innerHTML = state.categories.expense.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  bsel.value = state.categories.expense.includes(bcur) ? bcur : state.categories.expense[0];

  updateRecCategoryOptions();
}

function updateTxCategoryOptions() {
  const type = $('#txType').value;
  const cats = state.categories[type] || state.categories.expense;
  const sel = $('#txCategory');
  const cur = sel.value;
  sel.innerHTML = cats.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  sel.value = cats.includes(cur) ? cur : cats[0];
  $('#txToWallet').classList.toggle('hidden', type !== 'transfer');
}

function updateRecCategoryOptions() {
  const type = $('#rType').value;
  const cats = state.categories[type] || state.categories.expense;
  const sel = $('#rCategory');
  const cur = sel.value;
  sel.innerHTML = cats.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  sel.value = cats.includes(cur) ? cur : cats[0];
}

function fillWalletSelects() {
  const opts = state.wallets.map(w => `<option value="${esc(w.id)}">${esc(w.name)}</option>`).join('');
  const has = v => state.wallets.some(w => w.id === v);

  const tw = $('#txWallet'); const tcur = tw.value;
  tw.innerHTML = opts;
  tw.value = has(tcur) ? tcur : (state.wallets[0] ? state.wallets[0].id : '');

  const ttw = $('#txToWallet'); const ttwcur = ttw.value;
  ttw.innerHTML = opts;
  ttw.value = has(ttwcur) ? ttwcur : (state.wallets[1] ? state.wallets[1].id : ttw.value);

  const rw = $('#rWallet'); const rcur = rw.value;
  rw.innerHTML = opts;
  rw.value = has(rcur) ? rcur : (state.wallets[0] ? state.wallets[0].id : '');
}

/* ============================================================
   NOTIFIKASI & REMINDER (16)
   ============================================================ */
function computeReminders() {
  const out = [];
  const today = todayISO();

  state.goals.forEach(g => {
    if (g.deadline && g.saved < g.target) {
      const d = daysDiff(today, g.deadline);
      if (d >= 0 && d <= 14) out.push(`🎯 Target "${g.name}" ${d === 0 ? 'jatuh tempo hari ini' : `${d} hari lagi`}`);
      else if (d < 0) out.push(`🎯 Target "${g.name}" terlewat ${Math.abs(d)} hari`);
    }
  });

  state.wishlist.forEach(w => {
    if (w.deadline && w.saved < w.target) {
      const d = daysDiff(today, w.deadline);
      if (d >= 0 && d <= 14) out.push(`🛍️ Wishlist "${w.name}" ${d === 0 ? 'target hari ini' : `${d} hari lagi`}`);
    }
  });

  state.debts.forEach(d => {
    if (d.paid < d.amount && d.due) {
      const days = daysDiff(today, d.due);
      if (days >= 0 && days <= 7) {
        out.push(`💳 ${d.type === 'debt' ? 'Bayar hutang' : 'Tagih piutang'} "${d.name}" ${days === 0 ? 'hari ini' : `${days} hari lagi`} · sisa ${IDR(d.amount - d.paid)}`);
      } else if (days < 0) {
        out.push(`⚠️ ${d.type === 'debt' ? 'Hutang' : 'Piutang'} "${d.name}" sudah lewat ${Math.abs(days)} hari`);
      }
    }
  });

  if (state.kipk.disburseDate) {
    const d = daysDiff(today, state.kipk.disburseDate);
    if (d >= 0 && d <= 14) out.push(`🎓 Pencairan KIP-K ${d === 0 ? 'hari ini' : `${d} hari lagi`} · ${IDR(state.kipk.amount)}`);
    else if (d < 0) out.push(`🎓 Jadwal pencairan KIP-K sudah lewat ${Math.abs(d)} hari`);
  }

  const mk = today.slice(0, 7);
  state.budgets.filter(b => b.month === mk).forEach(b => {
    const spent = state.transactions
      .filter(t => t.type === 'expense' && t.category === b.category && t.date.slice(0, 7) === mk)
      .reduce((s, t) => s + t.amount, 0);
    if (spent > b.limit) out.push(`📊 Anggaran "${b.category}" melebihi batas (${IDR(spent)} / ${IDR(b.limit)})`);
  });

  state.recurring.filter(r => r.active && r.nextDate <= today).forEach(r => {
    out.push(`🔁 Transaksi rutin "${r.name}" jatuh tempo ${r.nextDate}`);
  });

  return out;
}

function renderReminders() {
  const items = computeReminders();
  const el = $('#reminderList');
  const dot = $('#reminderDot');

  if (dot) dot.classList.toggle('hidden', items.length === 0);
  if (!el) return;
  if (!items.length) { el.innerHTML = '<p class="empty">Tidak ada pengingat. Semua aman 👍</p>'; return; }
  el.innerHTML = items.map(r => `<div class="row"><div class="row-main"><span class="tx-cat" style="font-size:12.5px;font-weight:600">${esc(r)}</span></div></div>`).join('');
}

function requestNotificationPermission() {
  if (!('Notification' in window) || !state) return;
  const show = () => {
    const items = computeReminders();
    new Notification('FinTrack — Pengingat', { body: items.length ? items.slice(0, 3).join('\n') : 'Tidak ada pengingat.' });
  };
  if (Notification.permission === 'granted') { show(); return; }
  if (Notification.permission === 'denied') return;
  Notification.requestPermission().then(p => { if (p === 'granted') show(); });
}

/* ============================================================
   EXPORT / IMPORT (12)
   ============================================================ */
function exportJSON() {
  const payload = { app: 'FinTrack', version: 1, exportedAt: new Date().toISOString(), data: state };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `fintrack-backup-${todayISO()}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  logAudit('Export', 'Backup JSON diunduh');
  scheduleSave();
  toast('Backup diekspor. File ini tidak terenkripsi 📁');
}

function importJSON() {
  const file = $('#importFile').files[0];
  const msg = $('#importMsg');
  if (!file) { msg.textContent = 'Pilih file JSON terlebih dahulu.'; return; }
  if (file.size > 20 * 1024 * 1024) { msg.textContent = '❌ File terlalu besar (maksimal 20 MB).'; return; }

  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(reader.result);
      const data = parsed && parsed.data ? parsed.data : parsed;
      if (!data || typeof data !== 'object' || !Array.isArray(data.wallets) || !Array.isArray(data.transactions)) {
        throw new Error('Struktur data tidak valid');
      }
      const clean = migrate(data);
      const info = `${clean.wallets.length} dompet, ${clean.transactions.length} transaksi`;
      if (!confirm(`Import akan MENGGANTI semua data saat ini dengan: ${info}. Lanjutkan?`)) { msg.textContent = 'Import dibatalkan.'; return; }

      state = clean;
      logAudit('Import', `Restore dari file: ${file.name}`);
      save().then(() => {
        renderAll();
        msg.textContent = '✅ Restore berhasil: ' + info;
        toast('Data berhasil direstore ✅');
      });
    } catch (e) {
      msg.textContent = '❌ Gagal: ' + e.message;
      toast('File tidak valid ❌');
    }
  };
  reader.readAsText(file);
}

/* ============================================================
   EVENT BINDING (dipanggil sekali)
   ============================================================ */
function bindEvents() {

  /* ---------- Tabs ---------- */
  $$('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      $$('.tab-btn').forEach(x => x.classList.remove('active'));
      btn.classList.add('active');
      $$('.tab-panel').forEach(p => p.classList.remove('active'));
      const panel = $('#tab-' + btn.dataset.tab);
      if (panel) panel.classList.add('active');

      if (!state) return;
      if (btn.dataset.tab === 'analitik') renderAnalytics();
      if (btn.dataset.tab === 'kalender') renderCalendar();
      if (btn.dataset.tab === 'pengaturan') renderSettings();
    });
  });

  let rz = null;
  window.addEventListener('resize', () => {
    clearTimeout(rz);
    rz = setTimeout(() => { if (state && $('#tab-analitik').classList.contains('active')) renderAnalytics(); }, 200);
  });

  /* ---------- Theme ---------- */
  $('#btnTheme').addEventListener('click', toggleTheme);
  $('#btnTheme2').addEventListener('click', toggleTheme);
  $('#accentRow').addEventListener('click', e => {
    const sw = e.target.closest('.accent-swatch');
    if (!sw) return;
    applyTheme(meta.theme, sw.dataset.accent);
  });

  /* ---------- Reminders ---------- */
  $('#btnReminders').addEventListener('click', e => {
    e.stopPropagation();
    if (!state) return;
    const p = $('#reminderPanel');
    p.classList.toggle('hidden');
    renderReminders();
    if (!p.classList.contains('hidden')) requestNotificationPermission();
  });
  document.addEventListener('click', e => {
    const p = $('#reminderPanel');
    if (!p.classList.contains('hidden') && !p.contains(e.target) && !e.target.closest('#btnReminders')) {
      p.classList.add('hidden');
    }
  });

  /* ---------- Lock ---------- */
  $('#btnLock').addEventListener('click', lockNow);
  $('#btnLockNow').addEventListener('click', lockNow);

  /* ---------- PIN management ---------- */
  $('#btnSetPin').addEventListener('click', async () => {
    const pin = $('#pinInput').value.trim();
    const old = $('#pinOld').value.trim();
    if (!/^\d{4,8}$/.test(pin)) { toast('PIN harus 4-8 digit angka.'); return; }
    if (meta.pinSet && old !== lockPass) { toast('PIN lama salah.'); return; }

    const btn = $('#btnSetPin');
    btn.disabled = true;
    const ok = await rekey(pin, true);
    btn.disabled = false;
    if (!ok) { toast('Gagal mengatur PIN. Data tidak berubah.'); return; }

    logAudit('Keamanan', 'PIN diatur');
    $('#pinInput').value = ''; $('#pinOld').value = '';
    toast('PIN berhasil diatur 🔐');
    scheduleSave();
    renderSettings();
  });

  $('#btnClearPin').addEventListener('click', async () => {
    if (!meta.pinSet) { toast('PIN belum diatur.'); return; }
    if ($('#pinOld').value.trim() !== lockPass) { toast('Isi PIN lama dengan benar untuk menghapus PIN.'); return; }
    if (!confirm('Hapus PIN? Data hanya akan dilindungi kunci perangkat, bukan PIN.')) return;

    const ok = await rekey(meta.deviceSecret, false);
    if (!ok) { toast('Gagal menghapus PIN. Data tidak berubah.'); return; }
    logAudit('Keamanan', 'PIN dihapus');
    $('#pinOld').value = '';
    clearTimeout(idleTimer);
    toast('PIN dihapus.');
    scheduleSave();
    renderSettings();
  });

  $('#btnSaveIdle').addEventListener('click', () => {
    const v = clamp(Number($('#idleTimeout').value) || 5, 1, 120);
    meta.idleTimeout = v;
    saveMeta();
    resetIdle();
    toast(`Auto-lock diset ${v} menit.`);
  });

  /* ---------- PWA install ---------- */
  $('#btnInstall').addEventListener('click', async () => {
    if (!deferredPrompt) { toast('Install prompt belum tersedia.'); return; }
    deferredPrompt.prompt();
    const res = await deferredPrompt.userChoice;
    if (res.outcome === 'accepted') toast('Aplikasi di-install 🎉');
    deferredPrompt = null;
    pwaInfo.prompt = false;
    $('#btnInstall').classList.add('hidden');
    renderSettings();
  });

  /* ---------- Cloud sync ---------- */
  $('#btnPush').addEventListener('click', pushCloud);
  $('#btnPull').addEventListener('click', pullCloud);
  $('#btnSyncNow').addEventListener('click', syncNow);

  /* ---------- Export / Import ---------- */
  $('#btnExport').addEventListener('click', exportJSON);
  $('#btnImport').addEventListener('click', importJSON);

  /* ---------- KIP-K ---------- */
  $('#kipkSave').addEventListener('click', () => {
    state.kipk.amount = money($('#kipkAmount').value);
    state.kipk.disburseDate = okDate($('#kipkDate').value);
    logAudit('KIP-K', 'Jadwal pencairan diperbarui');
    scheduleSave();
    renderAll();
    toast('Jadwal KIP-K disimpan.');
  });

  $('#kipkDisburse').addEventListener('click', () => {
    const amount = money($('#kipkAmount').value) || state.kipk.amount || 0;
    if (amount <= 0) { toast('Isi nominal pencairan dulu.'); return; }
    const w = state.wallets[0];
    if (!w) { toast('Tambahkan dompet dulu.'); return; }

    const id = `kipk_${todayISO()}`;                 // satu pencairan per hari, tahan klik ganda
    if (state.transactions.some(t => t.id === id)) { toast('Pencairan hari ini sudah tercatat.'); return; }

    state.transactions.push({
      id, type: 'income', amount, category: 'KIP-K', walletId: w.id,
      note: 'Pencairan KIP-K', date: todayISO(), createdAt: new Date().toISOString()
    });
    logAudit('KIP-K', `Pencairan ${IDR(amount)} dicatat`);
    scheduleSave();
    renderAll();
    toast('Pencairan KIP-K dicatat 🎓');
  });

  /* ---------- Transaksi ---------- */
  $('#txType').addEventListener('change', updateTxCategoryOptions);

  $('#txForm').addEventListener('submit', e => {
    e.preventDefault();
    const type = $('#txType').value;
    const amount = money($('#txAmount').value);
    if (amount <= 0) { toast('Nominal harus lebih dari 0.'); return; }

    const t = {
      id: uid(), type, amount,
      category: $('#txCategory').value,
      walletId: $('#txWallet').value,
      date: okDate($('#txDate').value) || todayISO(),
      note: str($('#txNote').value.trim(), 200),
      createdAt: new Date().toISOString()
    };
    if (type === 'transfer') {
      if (!$('#txToWallet').value || $('#txToWallet').value === t.walletId) {
        toast('Pilih dompet tujuan yang berbeda.'); return;
      }
      t.toWalletId = $('#txToWallet').value;
    }

    state.transactions.push(t);
    logAudit('Tambah transaksi', `${type} ${IDR(amount)} · ${t.category}`);
    scheduleSave();
    $('#txAmount').value = '';
    $('#txNote').value = '';
    renderAll();
    toast('Transaksi tersimpan ✅');
  });

  ['#fSearch', '#fType', '#fCategory', '#fFrom', '#fTo', '#fMin', '#fMax'].forEach(sel => {
    $(sel).addEventListener('input', renderTransactions);
    $(sel).addEventListener('change', renderTransactions);
  });
  $('#fReset').addEventListener('click', () => {
    ['#fSearch', '#fType', '#fCategory', '#fFrom', '#fTo', '#fMin', '#fMax'].forEach(sel => { $(sel).value = ''; });
    renderTransactions();
  });

  /* ---------- Dompet ---------- */
  $('#walletForm').addEventListener('submit', e => {
    e.preventDefault();
    const name = str($('#wName').value.trim(), 40);
    if (!name) return;
    state.wallets.push({
      id: uid(), name, initial: int($('#wInitial').value),
      color: okColor($('#wColor').value), split: 0
    });
    logAudit('Tambah dompet', name);
    scheduleSave();
    $('#wName').value = '';
    $('#wInitial').value = '0';
    renderAll();
    toast('Dompet ditambahkan 👛');
  });

  $('#splitApply').addEventListener('click', applySplit);

  /* ---------- Budget ---------- */
  $('#budgetForm').addEventListener('submit', e => {
    e.preventDefault();
    const category = $('#bCategory').value;
    const limit = money($('#bLimit').value);
    const month = okMonth($('#bMonth').value) || todayISO().slice(0, 7);
    if (!category || limit <= 0) { toast('Lengkapi data anggaran.'); return; }

    const existing = state.budgets.find(b => b.category === category && b.month === month);
    if (existing) { existing.limit = limit; toast('Anggaran diperbarui.'); }
    else { state.budgets.push({ id: uid(), category, limit, month }); toast('Anggaran ditambahkan.'); }

    logAudit('Anggaran', `${category} · ${month} · ${IDR(limit)}`);
    scheduleSave();
    $('#bLimit').value = '';
    renderAll();
  });

  /* ---------- Goal ---------- */
  $('#goalForm').addEventListener('submit', e => {
    e.preventDefault();
    const name = str($('#gName').value.trim(), 60);
    const target = money($('#gTarget').value);
    if (!name || target <= 0) { toast('Lengkapi nama & target.'); return; }

    const milestones = [25, 50, 75, 100].map(p => ({
      id: uid(), label: `${p}%`, amount: Math.round((target * p) / 100)
    }));

    state.goals.push({
      id: uid(), name, target,
      saved: money($('#gSaved').value),
      deadline: okDate($('#gDeadline').value),
      milestones
    });
    logAudit('Tambah target', name);
    scheduleSave();
    $('#gName').value = ''; $('#gTarget').value = ''; $('#gSaved').value = '0'; $('#gDeadline').value = '';
    renderAll();
    toast('Target ditambahkan 🎯');
  });

  /* ---------- Wishlist ---------- */
  $('#wishForm').addEventListener('submit', e => {
    e.preventDefault();
    const name = str($('#wiName').value.trim(), 60);
    const target = money($('#wiTarget').value);
    if (!name || target <= 0) { toast('Lengkapi data wishlist.'); return; }

    state.wishlist.push({
      id: uid(), name, target,
      saved: money($('#wiSaved').value),
      deadline: okDate($('#wiDeadline').value)
    });
    logAudit('Tambah wishlist', name);
    scheduleSave();
    $('#wiName').value = ''; $('#wiTarget').value = ''; $('#wiSaved').value = '0'; $('#wiDeadline').value = '';
    renderAll();
    toast('Wishlist ditambahkan 🛍️');
  });

  /* ---------- Debt ---------- */
  $('#debtForm').addEventListener('submit', e => {
    e.preventDefault();
    const name = str($('#dName').value.trim(), 60);
    const amount = money($('#dAmount').value);
    if (!name || amount <= 0) { toast('Lengkapi data hutang/piutang.'); return; }

    state.debts.push({
      id: uid(),
      type: DEBT_TYPES.includes($('#dType').value) ? $('#dType').value : 'debt',
      name, amount, paid: 0, due: okDate($('#dDue').value)
    });
    logAudit('Tambah hutang/piutang', name);
    scheduleSave();
    $('#dName').value = ''; $('#dAmount').value = ''; $('#dDue').value = '';
    renderAll();
    toast('Catatan tersimpan 💳');
  });

  /* ---------- Recurring ---------- */
  $('#rType').addEventListener('change', updateRecCategoryOptions);

  $('#recForm').addEventListener('submit', e => {
    e.preventDefault();
    const name = str($('#rName').value.trim(), 60);
    const amount = money($('#rAmount').value);
    if (!name || amount <= 0) { toast('Lengkapi data rutin.'); return; }

    const nextDate = okDate($('#rNext').value) || todayISO();
    state.recurring.push({
      id: uid(), name, amount,
      type: REC_TYPES.includes($('#rType').value) ? $('#rType').value : 'expense',
      category: $('#rCategory').value,
      walletId: $('#rWallet').value,
      freq: FREQS.includes($('#rFreq').value) ? $('#rFreq').value : 'monthly',
      nextDate, anchorDay: parseISO(nextDate).getDate(), active: true
    });
    logAudit('Tambah rutin', name);
    scheduleSave();
    $('#rName').value = ''; $('#rAmount').value = '';
    processRecurring();
    renderAll();
    toast('Transaksi rutin ditambahkan 🔁');
  });

  /* ---------- Calendar nav ---------- */
  $('#calPrev').addEventListener('click', () => { calMonth.setMonth(calMonth.getMonth() - 1); renderCalendar(); });
  $('#calNext').addEventListener('click', () => { calMonth.setMonth(calMonth.getMonth() + 1); renderCalendar(); });
  const pickDay = e => {
    const cell = e.target.closest('[data-cal-day]');
    if (!cell) return;
    calSelected = cell.dataset.calDay;
    renderCalendar();
  };
  $('#calGrid').addEventListener('click', pickDay);
  $('#calGrid').addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickDay(e); } });

  /* ============================================================
     DELEGATED EVENTS (hapus & aksi baris)
     ============================================================ */
  document.addEventListener('click', e => {
    if (!state) return;

    const delTx = e.target.closest('[data-del-tx]');
    if (delTx) {
      const id = delTx.dataset.delTx;
      const t = state.transactions.find(x => x.id === id);
      withUndo('Transaksi dihapus', () => {
        state.transactions = state.transactions.filter(x => x.id !== id);
        logAudit('Hapus transaksi', t ? `${t.category} ${IDR(t.amount)}` : id);
      });
      return;
    }

    const delW = e.target.closest('[data-del-wallet]');
    if (delW) {
      const id = delW.dataset.delWallet;
      if (state.wallets.length <= 1) { toast('Minimal satu dompet harus ada.'); return; }
      const w = state.wallets.find(x => x.id === id);
      if (!w) return;
      const n = state.transactions.filter(t => t.walletId === id || t.toWalletId === id).length;
      if (!confirm(`Hapus dompet "${w.name}"?\n${n} transaksi terkait (termasuk transfer masuk dan keluar) ikut terhapus, jadi saldo dompet lain bisa berubah.`)) return;
      withUndo('Dompet dihapus', () => {
        state.wallets = state.wallets.filter(x => x.id !== id);
        state.transactions = state.transactions.filter(t => t.walletId !== id && t.toWalletId !== id);
        state.recurring = state.recurring.filter(r => r.walletId !== id);
        logAudit('Hapus dompet', w.name);
      });
      return;
    }

    const delB = e.target.closest('[data-del-budget]');
    if (delB) {
      withUndo('Anggaran dihapus', () => {
        state.budgets = state.budgets.filter(b => b.id !== delB.dataset.delBudget);
        logAudit('Hapus anggaran', '');
      });
      return;
    }

    const delG = e.target.closest('[data-del-goal]');
    if (delG) {
      const g = state.goals.find(x => x.id === delG.dataset.delGoal);
      withUndo('Target dihapus', () => {
        state.goals = state.goals.filter(x => x.id !== delG.dataset.delGoal);
        logAudit('Hapus target', g ? g.name : '');
      });
      return;
    }

    const addMs = e.target.closest('[data-add-ms]');
    if (addMs) {
      const gid = addMs.dataset.addMs;
      const g = state.goals.find(x => x.id === gid);
      if (!g) return;
      const amtEl = $$('[data-ms-amount]').find(x => x.dataset.msAmount === gid);
      const lblEl = $$('[data-ms-label]').find(x => x.dataset.msLabel === gid);
      const amount = money(amtEl ? amtEl.value : 0);
      const label = str((lblEl ? lblEl.value : '').trim(), 30) || IDR(amount);
      if (amount <= 0) { toast('Isi nominal milestone.'); return; }
      g.milestones = g.milestones || [];
      g.milestones.push({ id: uid(), label, amount });
      logAudit('Milestone', `${g.name} → ${label}`);
      scheduleSave();
      renderAll();
      return;
    }

    const delWi = e.target.closest('[data-del-wish]');
    if (delWi) {
      withUndo('Wishlist dihapus', () => {
        state.wishlist = state.wishlist.filter(w => w.id !== delWi.dataset.delWish);
        logAudit('Hapus wishlist', '');
      });
      return;
    }

    const delD = e.target.closest('[data-del-debt]');
    if (delD) {
      withUndo('Catatan dihapus', () => {
        state.debts = state.debts.filter(d => d.id !== delD.dataset.delDebt);
        logAudit('Hapus hutang/piutang', '');
      });
      return;
    }

    const payD = e.target.closest('[data-pay-debt]');
    if (payD) {
      const id = payD.dataset.payDebt;
      const d = state.debts.find(x => x.id === id);
      if (!d) return;
      const input = $$('[data-pay-input]').find(x => x.dataset.payInput === id);
      const amt = money(input ? input.value : 0);
      if (amt <= 0) { toast('Isi jumlah pembayaran.'); return; }
      d.paid = Math.min(d.amount, d.paid + amt);
      logAudit('Bayar ' + (d.type === 'debt' ? 'hutang' : 'piutang'), `${d.name} · ${IDR(amt)}`);
      scheduleSave();
      renderAll();
      toast(d.paid >= d.amount ? 'Lunas! ✅' : 'Pembayaran dicatat.');
      return;
    }

    const togR = e.target.closest('[data-toggle-rec]');
    if (togR) {
      const r = state.recurring.find(x => x.id === togR.dataset.toggleRec);
      if (!r) return;
      r.active = !r.active;
      logAudit('Recurring', `${r.name} → ${r.active ? 'aktif' : 'nonaktif'}`);
      scheduleSave();
      renderAll();
      return;
    }

    const delR = e.target.closest('[data-del-rec]');
    if (delR) {
      withUndo('Transaksi rutin dihapus', () => {
        state.recurring = state.recurring.filter(r => r.id !== delR.dataset.delRec);
        logAudit('Hapus rutin', '');
      });
      return;
    }
  });

  /* ---------- INLINE EDIT (5) ---------- */
  document.addEventListener('change', e => {
    if (!state) return;
    const el = e.target;
    if (!el.dataset) return;

    if (el.dataset.txAmount) {
      const t = state.transactions.find(x => x.id === el.dataset.txAmount);
      if (!t) return;
      const val = money(el.value);
      if (val <= 0) { toast('Nominal harus lebih dari 0.'); renderTransactions(); return; }
      logAudit('Edit nominal transaksi', `${t.category}: ${IDR(t.amount)} → ${IDR(val)}`);
      t.amount = val;
      scheduleSave();
      renderAll();
      return;
    }

    if (el.dataset.walletBal) {
      const w = state.wallets.find(x => x.id === el.dataset.walletBal);
      if (!w) return;
      const newBal = int(el.value);
      w.initial = newBal - netTx(w.id);
      logAudit('Edit saldo dompet', `${w.name} → ${IDR(newBal)}`);
      scheduleSave();
      renderAll();
      return;
    }

    if (el.dataset.walletSplit) {
      const w = state.wallets.find(x => x.id === el.dataset.walletSplit);
      if (!w) return;
      w.split = clamp(int(el.value), 0, 100);
      scheduleSave();
      updateSplitTotal();
      return;
    }

    if (el.dataset.goalSaved) {
      const g = state.goals.find(x => x.id === el.dataset.goalSaved);
      if (!g) return;
      g.saved = money(el.value);
      logAudit('Edit target', `${g.name} → ${IDR(g.saved)}`);
      scheduleSave();
      renderAll();
      return;
    }

    if (el.dataset.wishSaved) {
      const w = state.wishlist.find(x => x.id === el.dataset.wishSaved);
      if (!w) return;
      w.saved = money(el.value);
      logAudit('Edit wishlist', `${w.name} → ${IDR(w.saved)}`);
      scheduleSave();
      renderAll();
      return;
    }
  });
}

/* ============================================================
   INIT
   ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
  setDateDefaults();
  boot();
});

})();
