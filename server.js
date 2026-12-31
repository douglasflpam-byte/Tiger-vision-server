'use strict';
/*
 * TIGER VISION — servidor + painel do administrador chefe.
 * Node.js somente com módulos nativos. Rode com: node server.js
 * Segredos vêm SOMENTE de variáveis de ambiente (ou de um .env ao lado
 * deste arquivo). Não há senha padrão: sem configuração, não inicia.
 */
const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

/* ------------------------------------------------------------------ */
/* .env simples (não sobrescreve variáveis já presentes no ambiente)  */
/* ------------------------------------------------------------------ */
function loadDotEnv() {
  const envPath = path.join(__dirname, '.env');
  let text;
  try { text = fs.readFileSync(envPath, 'utf8'); } catch { return; }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    if (Object.prototype.hasOwnProperty.call(process.env, key)) continue;
    let value = m[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
}
loadDotEnv();

/* ------------------------------------------------------------------ */
/* Configuração e validação dos segredos                              */
/* ------------------------------------------------------------------ */
function parseEncryptionKey(raw) {
  if (!raw) return null;
  const value = String(raw).trim();
  let buf = null;
  if (/^[0-9a-fA-F]{64}$/.test(value)) buf = Buffer.from(value, 'hex');
  else {
    try { buf = Buffer.from(value, 'base64'); } catch { buf = null; }
  }
  return buf && buf.length === 32 ? buf : null;
}

function parseAdminHash(raw) {
  // Formato: scrypt$N$r$p$saltBase64$hashBase64  (gere com tools/hash-password.js)
  if (!raw) return null;
  const parts = String(raw).trim().split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
  const N = Number(parts[1]); const r = Number(parts[2]); const p = Number(parts[3]);
  if (!Number.isInteger(N) || N < 1024 || N > 1048576 || (N & (N - 1)) !== 0) return null;
  if (!Number.isInteger(r) || r < 1 || r > 32) return null;
  if (!Number.isInteger(p) || p < 1 || p > 16) return null;
  let salt; let hash;
  try {
    salt = Buffer.from(parts[4], 'base64');
    hash = Buffer.from(parts[5], 'base64');
  } catch { return null; }
  if (salt.length < 16 || hash.length < 32) return null;
  return { N, r, p, salt, hash };
}

function boolEnv(name, fallback) {
  const v = process.env[name];
  if (v === undefined || v === '') return fallback;
  return ['1', 'true', 'sim', 'yes', 'on'].includes(String(v).trim().toLowerCase());
}

const configErrors = [];
const ADMIN_HASH = parseAdminHash(process.env.ADMIN_PASSWORD_HASH);
if (!process.env.ADMIN_PASSWORD_HASH) {
  configErrors.push('ADMIN_PASSWORD_HASH não definido. Gere com: node tools/hash-password.js');
} else if (!ADMIN_HASH) {
  configErrors.push('ADMIN_PASSWORD_HASH inválido. Formato esperado: scrypt$N$r$p$saltBase64$hashBase64 (gere com: node tools/hash-password.js)');
}
const ENCRYPTION_KEY = parseEncryptionKey(process.env.ENCRYPTION_KEY);
if (!process.env.ENCRYPTION_KEY) {
  configErrors.push('ENCRYPTION_KEY não definida. Gere com: node tools/generate-key.js');
} else if (!ENCRYPTION_KEY) {
  configErrors.push('ENCRYPTION_KEY inválida: precisa ser 32 bytes em base64 ou 64 caracteres hexadecimais (gere com: node tools/generate-key.js)');
}
const SESSION_SECRET = String(process.env.SESSION_SECRET || '');
if (!SESSION_SECRET) {
  configErrors.push('SESSION_SECRET não definido. Gere com: node tools/generate-key.js');
} else if (SESSION_SECRET.length < 32) {
  configErrors.push('SESSION_SECRET muito curto: use pelo menos 32 caracteres (gere com: node tools/generate-key.js)');
}
const PORT = process.env.PORT === undefined ? 3000 : Number(process.env.PORT);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  configErrors.push('PORT inválida: use um número entre 1 e 65535 (padrão 3000).');
}
const HOST = String(process.env.HOST || '0.0.0.0');
const DATA_FILE = process.env.DATA_FILE
  ? path.resolve(process.env.DATA_FILE)
  : path.join(__dirname, 'data', 'db.json');
const TRUST_PROXY = boolEnv('TRUST_PROXY', false);
const COOKIE_SECURE_RAW = String(process.env.COOKIE_SECURE || 'auto').trim().toLowerCase();
const SESSION_TTL_MS = (() => {
  const hours = Number(process.env.SESSION_TTL_HOURS || 12);
  const safe = Number.isFinite(hours) && hours > 0 && hours <= 168 ? hours : 12;
  return safe * 60 * 60 * 1000;
})();
const APP_TIME_ZONE = String(process.env.APP_TIME_ZONE || 'America/Sao_Paulo');
try { new Intl.DateTimeFormat('pt-BR', { timeZone: APP_TIME_ZONE }); }
catch { configErrors.push('APP_TIME_ZONE inválido: use um fuso como America/Sao_Paulo.'); }

if (configErrors.length) {
  console.error('TIGER VISION: o servidor NÃO foi iniciado. Corrija a configuração:');
  for (const e of configErrors) console.error('  - ' + e);
  console.error('Copie .env.example para .env, preencha os valores gerados e rode de novo: node server.js');
  console.error('Nunca coloque segredos reais no código nem envie o .env para o Git.');
  process.exit(1);
}

const BODY_LIMIT = 64 * 1024;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;
const SYNC_LIMIT = 30;
const SYNC_WINDOW_MS = 60 * 1000;

/* ------------------------------------------------------------------ */
/* Banco em arquivo JSON: escrita atômica (tmp + rename) + lock       */
/* ------------------------------------------------------------------ */
const META_FIELDS = ['plot','cast','director','genre','year','duration','rating','poster','backdrop'];
let db = { version: 1, devices: [], banner: null, metadata: {}, notice: '' };

function saveDbSync() {
  const dir = path.dirname(DATA_FILE);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.db.json.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2) + '\n', { mode: 0o600 });
  const fd = fs.openSync(tmp, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, DATA_FILE);
  try { fs.chmodSync(DATA_FILE, 0o600); } catch { /* sistema sem chmod */ }
}

function loadDb() {
  if (!fs.existsSync(DATA_FILE)) { saveDbSync(); return; }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (err) {
    console.error(`TIGER VISION: arquivo de dados ilegível ou corrompido: ${DATA_FILE}`);
    console.error('O servidor não foi iniciado para não apagar nada. Restaure um backup válido (veja o README).');
    console.error('Detalhe: ' + err.message);
    process.exit(1);
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.devices)) {
    console.error(`TIGER VISION: formato inesperado no arquivo de dados: ${DATA_FILE}`);
    console.error('O servidor não foi iniciado. Restaure um backup válido (veja o README).');
    process.exit(1);
  }
  db = { version: 1, devices: parsed.devices, banner: normalizeBanner(parsed.banner), metadata: normalizeMetadataDb(parsed.metadata), notice: String(parsed.notice||'').slice(0,500) };
}
loadDb();

/* Backup: cópia diária automática (últimas 7) + download/restauração no painel. */
const BACKUP_DIR = path.join(path.dirname(DATA_FILE), 'backups');
function listBackups() {
  try {
    return fs.readdirSync(BACKUP_DIR)
      .filter((n) => /^backup-\d{4}-\d{2}-\d{2}\.json$/.test(n))
      .sort().reverse()
      .map((name) => {
        let size = 0; try { size = fs.statSync(path.join(BACKUP_DIR, name)).size; } catch {}
        return { name, size };
      });
  } catch { return []; }
}
function ensureDailyBackup() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
    const target = path.join(BACKUP_DIR, `backup-${todayString()}.json`);
    if (!fs.existsSync(target)) {
      fs.copyFileSync(DATA_FILE, target);
      try { fs.chmodSync(target, 0o600); } catch {}
    }
    for (const old of listBackups().slice(7)) {
      try { fs.unlinkSync(path.join(BACKUP_DIR, old.name)); } catch {}
    }
  } catch (err) { console.error('Backup diário falhou:', err.message); }
}
ensureDailyBackup();

function validateBackup(parsed) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.devices)) return null;
  for (const d of parsed.devices) {
    if (!d || typeof d !== 'object') return null;
    if (typeof d.id !== 'string' || typeof d.name !== 'string' ||
        typeof d.deviceId !== 'string' || typeof d.deviceKeyHash !== 'string') return null;
    if (!isValidDateString(d.expiresAt)) return null;
    if (d.playlist !== null && d.playlist !== undefined) {
      if (typeof d.playlist !== 'object' ||
          !['m3u', 'xtream'].includes(d.playlist.type) ||
          typeof d.playlist.enc !== 'string') return null;
    }
  }
  return { version: 1, devices: parsed.devices, banner: normalizeBanner(parsed.banner), metadata: normalizeMetadataDb(parsed.metadata), notice: String(parsed.notice||'').slice(0,500) };
}

let mutationQueue = Promise.resolve();
function mutate(fn) {
  const run = mutationQueue.then(async () => {
    const snapshot = structuredClone(db);
    try {
      const result = fn(db);
      // Escrita atômica assíncrona: tmp no mesmo diretório + rename.
      const dir = path.dirname(DATA_FILE);
      await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
      const tmp = path.join(dir, `.db.json.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
      const handle = await fsp.open(tmp, 'w', 0o600);
      try {
        await handle.writeFile(JSON.stringify(db, null, 2) + '\n');
        await handle.sync();
      } finally { await handle.close(); }
      await fsp.rename(tmp, DATA_FILE);
      try { await fsp.chmod(DATA_FILE, 0o600); } catch { /* ok */ }
      ensureDailyBackup();
      return result;
    } catch (err) {
      db = snapshot; // volta ao estado anterior se algo falhar
      throw err;
    }
  });
  // Mantém a fila viva mesmo se uma operação falhar.
  mutationQueue = run.catch(() => {});
  return run;
}

/* ------------------------------------------------------------------ */
/* Utilidades                                                         */
/* ------------------------------------------------------------------ */
function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}
const esc = escapeHtml;

/* Banner da tela inicial do aplicativo (configurável pelo chefe). */
function validHttpUrl(value, maxLen = 2048) {
  const text = String(value ?? '').trim();
  if (!text || text.length > maxLen) return null;
  try {
    const u = new URL(text);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (!u.hostname) return null;
    return u.toString();
  } catch { return null; }
}

function normalizeBanner(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const imageUrl = validHttpUrl(raw.imageUrl);
  if (!imageUrl) return null;
  return {
    imageUrl,
    title: String(raw.title ?? '').trim().slice(0, 120),
    link: validHttpUrl(raw.link) || '',
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null,
  };
}


/* ------------------------------------------------------------------ */
/* Informações/sinopses (metadados) — sistema próprio do painel       */
/* Fonte manual (chefe) > automática (TVMaze grátis p/ séries;        */
/* TMDB opcional com TMDB_API_KEY grátis p/ filmes/séries).           */
/* Nada é inventado: cada registro guarda a fonte.                    */
/* ------------------------------------------------------------------ */
const TMDB_API_KEY = String(process.env.TMDB_API_KEY || '').trim();
const META_TTL_MS = 30 * 24 * 3600 * 1000;

function cleanTitle(raw) {
  let t = String(raw ?? '');
  t = t.replace(/\[[^\]]*\]/g, ' ').replace(/\([^)]*\)/g, ' ');
  t = t.replace(/\bS\d{1,2}\s*E\d{1,3}\b/gi, ' ').replace(/\bT\d{1,2}\s*E\d{1,3}\b/gi, ' ')
       .replace(/\b\d{1,2}x\d{1,3}\b/g, ' ');
  t = t.replace(/\b(4K|UHD|FHD|FULL\s*HD|HD|SD|H\.?265|HEVC|H\.?264|HDR|DUBLADO|LEGENDADO|DUAL|MP4|MKV|LAN[ÇC]AMENTO|TEMPORADA\s*\d+|EPIS[ÓO]DIO\s*\d+)\b/gi, ' ');
  t = t.replace(/\b(19|20)\d{2}\b/g, ' ');
  return t.replace(/[|_\-–—:;,.]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 160);
}
function metaKey(title, year, type) {
  const base = cleanTitle(title).normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  return `${type === 'series' ? 'series' : 'movie'}:${base}:${/^\d{4}$/.test(String(year||'')) ? year : ''}`;
}
function normalizeMetaEntry(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const out = { title: String(raw.title||'').slice(0,200), year: /^\d{4}$/.test(String(raw.year||'')) ? String(raw.year) : '',
    type: raw.type === 'series' ? 'series' : 'movie',
    source: ['manual','tvmaze','tmdb'].includes(raw.source) ? raw.source : 'manual',
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null };
  for (const f of META_FIELDS) out[f] = String(raw[f] ?? '').trim().slice(0, f==='plot'?4000:600);
  out.poster = validHttpUrl(out.poster) || ''; out.backdrop = validHttpUrl(out.backdrop) || '';
  return out;
}
function normalizeMetadataDb(raw) {
  const out = {};
  if (raw && typeof raw === 'object') {
    for (const [k,v] of Object.entries(raw).slice(0, 5000)) {
      const e = normalizeMetaEntry(v); if (e) out[String(k).slice(0,220)] = e;
    }
  }
  return out;
}
function stripHtml(t){ return String(t||'').replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim(); }
async function fetchJsonTimeout(url, ms=8000) {
  const ctl = new AbortController(); const timer = setTimeout(()=>ctl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'User-Agent': 'TigerVision/1.0 (painel de metadados)', 'Accept': 'application/json' } });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; } finally { clearTimeout(timer); }
}
async function enrichTvmaze(title) {
  const q = encodeURIComponent(cleanTitle(title));
  if (!q) return null;
  const show = await fetchJsonTimeout(`https://api.tvmaze.com/singlesearch/shows?q=${q}&embed=cast`);
  if (!show || !show.name) return null;
  const cast = (((show._embedded||{}).cast)||[]).slice(0,8).map(c=>c.person&&c.person.name).filter(Boolean).join(', ');
  const runtime = show.averageRuntime || show.runtime;
  return normalizeMetaEntry({ title: show.name, type:'series', source:'tvmaze',
    year: String(show.premiered||'').slice(0,4), plot: stripHtml(show.summary),
    genre: (show.genres||[]).join(', '), cast, director: '',
    duration: runtime ? `${runtime} min` : '',
    rating: show.rating && show.rating.average ? String(show.rating.average) : '',
    poster: show.image ? (show.image.original||show.image.medium||'') : '', backdrop: '',
    updatedAt: new Date().toISOString() });
}
async function enrichTmdb(title, year, type) {
  if (!TMDB_API_KEY) return null;
  const kind = type === 'series' ? 'tv' : 'movie';
  const q = encodeURIComponent(cleanTitle(title));
  if (!q) return null;
  const yearParam = /^\d{4}$/.test(String(year||'')) ? (kind==='movie' ? `&year=${year}` : `&first_air_date_year=${year}`) : '';
  const search = await fetchJsonTimeout(`https://api.themoviedb.org/3/search/${kind}?api_key=${encodeURIComponent(TMDB_API_KEY)}&language=pt-BR&query=${q}${yearParam}`);
  const hit = search && Array.isArray(search.results) ? search.results[0] : null;
  if (!hit || !hit.id) return null;
  const d = await fetchJsonTimeout(`https://api.themoviedb.org/3/${kind}/${hit.id}?api_key=${encodeURIComponent(TMDB_API_KEY)}&language=pt-BR&append_to_response=credits`);
  if (!d) return null;
  const credits = d.credits || {};
  const cast = (credits.cast||[]).slice(0,8).map(c=>c.name).filter(Boolean).join(', ');
  const director = kind==='movie'
    ? (credits.crew||[]).filter(c=>c.job==='Director').map(c=>c.name).join(', ')
    : (d.created_by||[]).map(c=>c.name).join(', ');
  const runtime = kind==='movie' ? d.runtime : ((d.episode_run_time||[])[0]);
  const date = d.release_date || d.first_air_date || '';
  return normalizeMetaEntry({ title: d.title || d.name || cleanTitle(title), type, source:'tmdb',
    year: String(date).slice(0,4), plot: d.overview||'', genre:(d.genres||[]).map(g=>g.name).join(', '),
    cast, director, duration: runtime ? `${Math.floor(runtime/60)?Math.floor(runtime/60)+'h ':''}${runtime%60? (runtime%60)+'min':''}`.trim() : '',
    rating: d.vote_average ? Number(d.vote_average).toFixed(1) : '',
    poster: d.poster_path ? `https://image.tmdb.org/t/p/w500${d.poster_path}` : '',
    backdrop: d.backdrop_path ? `https://image.tmdb.org/t/p/w1280${d.backdrop_path}` : '',
    updatedAt: new Date().toISOString() });
}
async function lookupMeta(title, year, type) {
  const key = metaKey(title, year, type);
  const altKey = metaKey(title, '', type);
  const existing = db.metadata[key] || db.metadata[altKey];
  if (existing && existing.source === 'manual') return existing;
  if (existing && existing.updatedAt && Date.now() - Date.parse(existing.updatedAt) < META_TTL_MS) return existing;
  let found = null;
  if (type === 'series') found = await enrichTvmaze(title);
  if (!found) found = await enrichTmdb(title, year, type);
  if (!found && type !== 'series') found = null; // filme sem TMDB: sem inventar
  if (found) {
    await mutate((data) => {
      data.metadata[key] = found;
      const keys = Object.keys(data.metadata);
      if (keys.length > 2000) { // poda automáticos mais antigos, nunca manuais
        const autos = keys.filter(k=>data.metadata[k].source!=='manual')
          .sort((a,b)=>String(data.metadata[a].updatedAt).localeCompare(String(data.metadata[b].updatedAt)));
        for (const k of autos.slice(0, keys.length-2000)) delete data.metadata[k];
      }
    }).catch(()=>{});
    return found;
  }
  return existing || null;
}


/* Fila por pasta/cartão (pedido do Douglas 2026-12-30): o aplicativo,
   ao abrir uma pasta de filmes/séries (ex.: Terror), envia os títulos
   daquela pasta; o painel baixa as informações em segundo plano, um
   por um com pausa, e guarda pra todos os clientes. Sem travar nada
   e sem abusar das fontes gratuitas. */
const metaQueue = [];
const metaQueueKeys = new Set();
const metaQueueStats = { received: 0, queued: 0, done: 0, found: 0, skippedCached: 0, skippedNoKey: 0 };
let metaWorkerRunning = false;
function enqueueMeta(items) {
  let queued = 0, cached = 0, noKey = 0;
  for (const raw of (Array.isArray(items) ? items : []).slice(0, 500)) {
    const title = String((raw && raw.title) || '').slice(0, 200);
    const year = String((raw && raw.year) || '').slice(0, 4);
    const type = raw && raw.type === 'series' ? 'series' : 'movie';
    if (!cleanTitle(title)) continue;
    metaQueueStats.received++;
    const key = metaKey(title, year, type);
    const altKey = metaKey(title, '', type);
    const existing = db.metadata[key] || db.metadata[altKey];
    if (existing && (existing.source === 'manual' ||
        (existing.updatedAt && Date.now() - Date.parse(existing.updatedAt) < META_TTL_MS))) {
      cached++; metaQueueStats.skippedCached++; continue;
    }
    if (type === 'movie' && !TMDB_API_KEY) { noKey++; metaQueueStats.skippedNoKey++; continue; }
    if (metaQueueKeys.has(key) || metaQueue.length >= 5000) continue;
    metaQueueKeys.add(key);
    metaQueue.push({ title, year, type, key });
    queued++; metaQueueStats.queued++;
  }
  runMetaWorker();
  return { queued, cached, noKey, pending: metaQueue.length };
}
async function runMetaWorker() {
  if (metaWorkerRunning) return;
  metaWorkerRunning = true;
  try {
    while (metaQueue.length) {
      const item = metaQueue.shift();
      metaQueueKeys.delete(item.key);
      try {
        const found = await lookupMeta(item.title, item.year, item.type);
        if (found) metaQueueStats.found++;
      } catch {}
      metaQueueStats.done++;
      await new Promise((r) => setTimeout(r, 1200)); // pausa: respeita a fonte gratuita
    }
  } finally { metaWorkerRunning = false; }
}

function normalizeDeviceId(input) {
  // Remove prefixo "TV-", ":", "-", espaços e qualquer separador; maiúsculas.
  let s = String(input ?? '').trim().toUpperCase();
  s = s.replace(/^TV[-:\s]+/, '');
  return s.replace(/[^A-Z0-9]/g, '');
}

function formatDeviceId(canonical) {
  if (/^[0-9A-F]{12}$/.test(canonical) || /^[0-9A-F]{16}$/.test(canonical)) return canonical.match(/.{2}/g).join(':');
  return canonical;
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function timingSafeStringEqual(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) {
    crypto.timingSafeEqual(ba, ba); // mantém o tempo parecido
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

function deviceKeyMatches(device, candidateKey) {
  const candidateHash = sha256Hex(String(candidateKey ?? '').trim());
  return timingSafeStringEqual(candidateHash, device.deviceKeyHash || '');
}

function encryptJson(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

function decryptJson(enc) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', ENCRYPTION_KEY, Buffer.from(enc.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(enc.tag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(enc.data, 'base64')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

function verifyAdminPassword(password) {
  return new Promise((resolve) => {
    crypto.scrypt(String(password), ADMIN_HASH.salt, ADMIN_HASH.hash.length,
      { N: ADMIN_HASH.N, r: ADMIN_HASH.r, p: ADMIN_HASH.p, maxmem: 128 * 1024 * 1024 },
      (err, derived) => {
        if (err) return resolve(false);
        resolve(derived.length === ADMIN_HASH.hash.length &&
          crypto.timingSafeEqual(derived, ADMIN_HASH.hash));
      });
  });
}

function todayString() {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: APP_TIME_ZONE, year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(new Date());
  const get = (t) => parts.find((p) => p.type === t).value;
  return `${get('year')}-${get('month')}-${get('day')}`;
}

function isValidDateString(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || ''));
  if (!m) return false;
  const y = Number(m[1]); const mo = Number(m[2]); const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function daysUntil(dateStr) {
  const [y, mo, d] = dateStr.split('-').map(Number);
  const [ty, tm, td] = todayString().split('-').map(Number);
  return Math.round((Date.UTC(y, mo - 1, d) - Date.UTC(ty, tm - 1, td)) / 86400000);
}

function deviceStatus(device) {
  if (device.blocked) return 'blocked';
  const days = daysUntil(device.expiresAt);
  if (days < 0) return 'expired';
  if (days <= 7) return 'expiring';
  return 'active';
}

function formatDateBR(dateStr) {
  if (!isValidDateString(dateStr)) return String(dateStr || '—');
  const [y, mo, d] = dateStr.split('-');
  return `${d}/${mo}/${y}`;
}

function formatDateTimeBR(iso) {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return new Intl.DateTimeFormat('pt-BR', {
    timeZone: APP_TIME_ZONE, day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  }).format(dt);
}

function hostOf(urlText) {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(urlText) ? urlText : 'http://' + urlText);
    return u.port ? `${u.hostname}:${u.port}` : u.hostname;
  } catch { return 'servidor cadastrado'; }
}

function maskUsername(username) {
  const u = String(username || '');
  if (!u) return '••••';
  return u.slice(0, 1) + '••••';
}

/** Resumo seguro da lista para o painel: nunca devolve URL/senha completas. */
function playlistSummary(device) {
  if (!device.playlist) return { type: 'none', label: 'Sem lista cadastrada' };
  try {
    const data = decryptJson(device.playlist.enc);
    if (device.playlist.type === 'm3u') {
      return { type: 'm3u', label: `M3U · ${hostOf(data.url)}` };
    }
    if (device.playlist.type === 'xtream') {
      return { type: 'xtream', label: `Xtream · ${hostOf(data.server)} · usuário ${maskUsername(data.username)}` };
    }
  } catch {
    return { type: device.playlist.type, label: 'Lista cadastrada (não foi possível ler — confira a ENCRYPTION_KEY)' };
  }
  return { type: 'none', label: 'Sem lista cadastrada' };
}

function clientIp(req) {
  let ip = req.socket.remoteAddress || '';
  if (TRUST_PROXY && req.headers['x-forwarded-for']) {
    ip = String(req.headers['x-forwarded-for']).split(',')[0].trim();
  }
  return ip.replace(/^::ffff:/, '').slice(0, 64) || 'desconhecido';
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

/* ------------------------------------------------------------------ */
/* HTTP: cabeçalhos seguros, cookies, sessões, CSRF, rate limit       */
/* ------------------------------------------------------------------ */
/* Único script do painel: máscara do Device ID/MAC (os ":" entram sozinhos
   enquanto digita/cola). Liberado no CSP só pelo hash exato deste conteúdo —
   nenhum outro script inline ou externo é permitido. */
const DEVICE_ID_MASK_SCRIPT = `(function(){var el=document.getElementById('deviceId');if(!el)return;` +
  `function hex(v){return v.toUpperCase().replace(/^TV[-:\\s]+/,'').replace(/[^0-9A-F]/g,'').slice(0,16);}` +
  `function fmt(h){return h.replace(/(.{2})(?=.)/g,'$1:');}` +
  `var prev=el.value;el.value=fmt(hex(el.value));prev=el.value;` +
  `el.addEventListener('input',function(e){var pos=el.selectionStart||el.value.length;` +
  `var before=hex(el.value.slice(0,pos)).length;var h=hex(el.value);` +
  `var deleting=e.inputType&&e.inputType.indexOf('delete')===0;` +
  `if(deleting&&h.length===hex(prev).length&&before>0){h=h.slice(0,before-1)+h.slice(before);before--;}` +
  `el.value=fmt(h);prev=el.value;` +
  `var caret=before+Math.floor(Math.max(0,before-1)/2);if(before===0)caret=0;` +
  `try{el.setSelectionRange(caret,caret);}catch(_){}});})();`;
const DEVICE_ID_MASK_HASH = crypto.createHash('sha256').update(DEVICE_ID_MASK_SCRIPT, 'utf8').digest('base64');

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy',
    `default-src 'self'; script-src 'sha256-${DEVICE_ID_MASK_HASH}'; style-src 'unsafe-inline'; ` +
    "img-src 'self' data: https: http:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    ...extraHeaders,
  });
  res.end(html);
}

function redirect(res, location, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(303, { Location: location, ...extraHeaders });
  res.end();
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const name = part.slice(0, idx).trim();
    try { out[name] = decodeURIComponent(part.slice(idx + 1).trim()); }
    catch { out[name] = part.slice(idx + 1).trim(); }
  }
  return out;
}

function isSecureRequest(req) {
  if (COOKIE_SECURE_RAW === '1' || COOKIE_SECURE_RAW === 'true') return true;
  if (COOKIE_SECURE_RAW === '0' || COOKIE_SECURE_RAW === 'false') return false;
  if (req.socket.encrypted) return true;
  return TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

function cookieHeader(req, name, value, maxAgeSeconds) {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSeconds}`,
  ];
  if (isSecureRequest(req)) parts.push('Secure');
  return parts.join('; ');
}

const sessions = new Map(); // sha256(token) -> { createdAt, expiresAt, csrf }
function signToken(token) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(token).digest('base64url');
}
function createSession() {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  sessions.set(sha256Hex(token), {
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    csrf: crypto.randomBytes(24).toString('base64url'),
  });
  return `${token}.${signToken(token)}`;
}
function getSession(req) {
  const raw = parseCookies(req).tv_session || '';
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const token = raw.slice(0, dot);
  const signature = raw.slice(dot + 1);
  if (!timingSafeStringEqual(signature, signToken(token))) return null;
  const key = sha256Hex(token);
  const session = sessions.get(key);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) { sessions.delete(key); return null; }
  return { ...session, key };
}
function destroySession(req) {
  const session = getSession(req);
  if (session) sessions.delete(session.key);
}
setInterval(() => {
  const now = Date.now();
  for (const [key, s] of sessions) if (s.expiresAt <= now) sessions.delete(key);
}, 10 * 60 * 1000).unref();

/* CSRF do formulário de login (antes de existir sessão): token assinado
 * guardado em cookie HttpOnly e repetido no campo oculto do formulário. */
function makeLoginCsrf() {
  const token = crypto.randomBytes(24).toString('base64url');
  return `${token}.${signToken('login:' + token)}`;
}
function validLoginCsrf(req, formValue) {
  const cookieValue = parseCookies(req).tv_login_csrf || '';
  if (!cookieValue || !formValue) return false;
  if (!timingSafeStringEqual(String(formValue), cookieValue)) return false;
  const dot = cookieValue.lastIndexOf('.');
  if (dot <= 0) return false;
  const token = cookieValue.slice(0, dot);
  return timingSafeStringEqual(cookieValue.slice(dot + 1), signToken('login:' + token));
}

function validSessionCsrf(session, formValue) {
  return Boolean(session && formValue &&
    timingSafeStringEqual(String(formValue), session.csrf));
}

function originMatchesHost(req) {
  // Atrás de proxies (Railway etc.) o Host interno difere do domínio público,
  // então a origem não é conferida aqui: a proteção CSRF é o token do formulário.
  return true;
}

/* Rate limit de login por IP, com atraso progressivo e bloqueio temporário. */
const loginAttempts = new Map(); // ip -> { failures: [ts], blockedUntil }
function loginBlockedFor(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return 0;
  const remaining = rec.blockedUntil - Date.now();
  return remaining > 0 ? remaining : 0;
}
function recordLoginFailure(ip) {
  const now = Date.now();
  const rec = loginAttempts.get(ip) || { failures: [], blockedUntil: 0 };
  rec.failures = rec.failures.filter((t) => now - t < LOGIN_WINDOW_MS);
  rec.failures.push(now);
  if (rec.failures.length >= LOGIN_MAX_FAILURES) {
    rec.blockedUntil = now + LOGIN_BLOCK_MS;
    rec.failures = [];
  }
  loginAttempts.set(ip, rec);
  return rec.failures.length;
}

/* Rate limit da API de sincronização: 30/min por IP + Device ID. */
const syncAttempts = new Map(); // chave -> [timestamps]
function syncRateLimited(key) {
  const now = Date.now();
  if (syncAttempts.size > 10000) {
    for (const [k, list] of syncAttempts) {
      if (!list.length || now - list[list.length - 1] > SYNC_WINDOW_MS) syncAttempts.delete(k);
    }
  }
  const list = (syncAttempts.get(key) || []).filter((t) => now - t < SYNC_WINDOW_MS);
  if (list.length >= SYNC_LIMIT) { syncAttempts.set(key, list); return true; }
  list.push(now);
  syncAttempts.set(key, list);
  return false;
}

function readBody(req, limit = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > limit) {
      const err = new Error('body_too_large'); err.code = 'BODY_TOO_LARGE';
      req.resume();
      return reject(err);
    }
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limit) {
        const err = new Error('body_too_large'); err.code = 'BODY_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/* ------------------------------------------------------------------ */
/* Visual do painel (TIGER VISION neon, sem arte externa)             */
/* ------------------------------------------------------------------ */
const CSS = `
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;
 background:#050508;color:#f4f4f8;min-height:100vh;
 background-image:radial-gradient(900px 420px at 15% -10%,rgba(255,106,0,.28),transparent 60%),
 radial-gradient(800px 420px at 90% 0%,rgba(0,170,255,.22),transparent 60%),
 radial-gradient(700px 500px at 50% 115%,rgba(150,60,255,.20),transparent 60%)}
a{color:#ffb25e}
.wrap{max-width:1080px;margin:0 auto;padding:20px 16px 48px}
.brand{text-align:center;padding:26px 10px 8px}
.brand .tiger{font-size:52px;line-height:1;filter:drop-shadow(0 0 18px rgba(255,106,0,.75))}
.brand h1{margin:8px 0 2px;font-size:clamp(30px,7vw,46px);letter-spacing:3px;font-weight:900;
 background:linear-gradient(90deg,#ff7a00,#ffc400,#00c2ff,#a855f7);
 -webkit-background-clip:text;background-clip:text;color:transparent}
.brand .slogan{letter-spacing:4px;font-size:11px;color:#c9c9d6;text-transform:uppercase}
.brand .slogan2{letter-spacing:3px;font-size:10px;color:#8f8fa3;text-transform:uppercase;margin-top:2px}
nav.top{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:18px 0}
nav.top a,nav.top button{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.18);
 color:#fff;text-decoration:none;padding:9px 16px;border-radius:999px;font-size:14px;cursor:pointer}
nav.top a:hover,nav.top button:hover{border-color:#ff7a00;box-shadow:0 0 12px rgba(255,122,0,.45)}
.card{background:rgba(16,16,26,.88);border:1px solid rgba(255,255,255,.12);border-radius:16px;
 padding:20px;margin:16px 0;box-shadow:0 10px 34px rgba(0,0,0,.5)}
.card h2{margin:0 0 14px;font-size:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:16px;text-align:center}
.stat b{display:block;font-size:34px}
.stat span{color:#b9b9ca;font-size:13px}
.stat.orange b{color:#ff9a3d}.stat.green b{color:#3ddc84}.stat.yellow b{color:#ffd23d}
.stat.red b{color:#ff5d5d}.stat.purple b{color:#c084fc}
label{display:block;margin:14px 0 6px;font-weight:600;font-size:14px}
label small{font-weight:400;color:#a7a7bb}
input[type=file],input[type=text],input[type=password],input[type=date],input[type=tel],input[type=search],textarea,select{
 width:100%;padding:12px;border-radius:10px;border:1px solid rgba(255,255,255,.22);
 background:#0b0b14;color:#fff;font-size:16px}
input:focus,textarea:focus,select:focus{outline:2px solid #ff7a00;border-color:#ff7a00}
textarea{min-height:74px;resize:vertical}
.btn{display:inline-block;border:0;cursor:pointer;text-decoration:none;text-align:center;
 padding:12px 20px;border-radius:10px;font-size:15px;font-weight:700;color:#14100a;
 background:linear-gradient(90deg,#ff7a00,#ffc400)}
.btn:hover{box-shadow:0 0 16px rgba(255,150,0,.65)}
.btn.blue{background:linear-gradient(90deg,#0090ff,#7c3aed);color:#fff}
.btn.ghost{background:rgba(255,255,255,.07);color:#fff;border:1px solid rgba(255,255,255,.22)}
.btn.danger{background:linear-gradient(90deg,#e11d48,#ff5d5d);color:#fff}
.btn.small{padding:8px 13px;font-size:13px;border-radius:8px}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.actions form{display:inline}
.alert{border-radius:12px;padding:13px 16px;margin:14px 0;font-size:14px}
.alert.ok{background:rgba(61,220,132,.13);border:1px solid rgba(61,220,132,.55)}
.alert.err{background:rgba(255,93,93,.13);border:1px solid rgba(255,93,93,.6)}
.alert.info{background:rgba(0,170,255,.12);border:1px solid rgba(0,170,255,.5)}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:10px 8px;border-bottom:1px solid rgba(255,255,255,.1);text-align:left;vertical-align:top}
th{color:#b9b9ca;font-size:12px;text-transform:uppercase;letter-spacing:1px}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;white-space:nowrap}
.badge.active{background:rgba(61,220,132,.18);color:#3ddc84}
.badge.expiring{background:rgba(255,210,61,.18);color:#ffd23d}
.badge.expired{background:rgba(255,93,93,.18);color:#ff8080}
.badge.blocked{background:rgba(192,132,252,.2);color:#d8b4fe}
.muted{color:#a7a7bb;font-size:13px}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.radio-row{display:flex;flex-wrap:wrap;gap:10px;margin-top:6px}
.radio-row label{margin:0;font-weight:600;background:rgba(255,255,255,.06);
 border:1px solid rgba(255,255,255,.18);padding:10px 14px;border-radius:10px;cursor:pointer}
fieldset{border:1px solid rgba(255,255,255,.14);border-radius:14px;margin:18px 0;padding:6px 16px 16px}
legend{padding:0 8px;font-weight:700;color:#ffb25e}
.searchrow{display:flex;gap:8px;flex-wrap:wrap}
.searchrow input{flex:1;min-width:200px}
.loginbox{max-width:420px;margin:24px auto}
.center{text-align:center}
@media(max-width:640px){th.hide,td.hide{display:none}.card{padding:16px}}
`;

function layout(title, bodyHtml, session) {
  const nav = session ? `
    <nav class="top">
      <a href="/admin">Visão geral</a>
      <a href="/admin/devices">Clientes / aparelhos</a>
      <a href="/admin/devices/new">+ Novo aparelho</a>
      <a href="/admin/banner">🖼 Banner do aplicativo</a>
      <a href="/admin/meta">🎬 Informações / Sinopses</a>
      <a href="/admin/backup">🔒 Backup</a>
      <form method="post" action="/logout" style="display:inline">
        <input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <button type="submit">Sair</button>
      </form>
    </nav>` : '';
  return `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${esc(title)} · TIGER VISION</title><style>${CSS}</style></head>
<body><div class="wrap">
<header class="brand"><div class="tiger" aria-hidden="true">🐯</div>
<h1>TIGER VISION</h1>
<div class="slogan">Um Novo Conceito em Entretenimento</div>
<div class="slogan2">IPTV + P2P · Painel do administrador</div></header>
${nav}
${bodyHtml}
</div></body></html>`;
}

function flashHtml(code) {
  const messages = {
    created: 'Aparelho cadastrado com sucesso. Peça para o cliente apertar “Já cadastrei, atualizar” na TV.',
    updated: 'Aparelho atualizado com sucesso.',
    deleted: 'Aparelho excluído.',
    blocked: 'Aparelho bloqueado.',
    unblocked: 'Aparelho desbloqueado.',
    logged_out: 'Você saiu do painel.',
    banner_saved: 'Banner salvo. Na TV, aperte Sincronizar para atualizar.',
    banner_cleared: 'Banner removido. O aplicativo volta ao banner padrão do tigre.',
    meta_saved: 'Informações salvas. O aplicativo já pode usar na tela de sinopse.',
    meta_deleted: 'Informações excluídas.',
    notice_saved: 'Aviso de programação salvo.',
    backup_restored: 'Backup restaurado com sucesso. Uma cópia de segurança do estado anterior foi guardada no servidor.',
  };
  return messages[code] ? `<div class="alert ok">${esc(messages[code])}</div>` : '';
}

function errorsHtml(errors) {
  if (!errors || !errors.length) return '';
  return `<div class="alert err"><strong>Confira:</strong><ul style="margin:6px 0 0;padding-left:18px">${
    errors.map((e) => `<li>${esc(e)}</li>`).join('')}</ul></div>`;
}

function statusBadge(device) {
  const status = deviceStatus(device);
  const labels = { active: 'Ativo', expiring: 'Vencendo', expired: 'Vencido', blocked: 'Bloqueado' };
  return `<span class="badge ${status}">${labels[status]}</span>`;
}

/* ------------------------------------------------------------------ */
/* Páginas do painel                                                  */
/* ------------------------------------------------------------------ */
function loginPage(csrf, error) {
  return layout('Entrar', `
  <div class="card loginbox">
    <h2 class="center">🔐 Entrar no painel</h2>
    ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
    <form method="post" action="/login">
      <input type="hidden" name="csrf" value="${esc(csrf)}">
      <label for="password">Senha do administrador chefe</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required autofocus>
      <div class="actions"><button class="btn" type="submit" style="flex:1">Entrar</button></div>
    </form>
    <p class="muted center">Acesso restrito. A sessão expira automaticamente.</p>
  </div>`, null);
}

function overviewPage(session, flash) {
  const devices = db.devices;
  const today = todayString();
  const counts = {
    total: devices.length,
    active: devices.filter((d) => !d.blocked && d.expiresAt >= today).length,
    expiring: devices.filter((d) => !d.blocked && daysUntil(d.expiresAt) >= 0 && daysUntil(d.expiresAt) <= 7).length,
    expired: devices.filter((d) => d.expiresAt < today).length,
    blocked: devices.filter((d) => d.blocked).length,
  };
  const recent = devices.filter((d) => d.lastSyncAt)
    .sort((a, b) => String(b.lastSyncAt).localeCompare(String(a.lastSyncAt))).slice(0, 10);
  const expiringSoon = devices
    .filter((d) => !d.blocked && daysUntil(d.expiresAt) >= 0 && daysUntil(d.expiresAt) <= 7)
    .sort((a, b) => a.expiresAt.localeCompare(b.expiresAt)).slice(0, 10);
  const syncLabels = { active: 'Ativo', blocked: 'Bloqueado', expired: 'Vencido' };

  return layout('Visão geral', `
  ${flashHtml(flash)}
  <div class="card"><h2>📊 Visão geral</h2>
    <div class="grid">
      <div class="stat orange"><b>${counts.total}</b><span>Aparelhos cadastrados</span></div>
      <div class="stat green"><b>${counts.active}</b><span>Ativos</span></div>
      <div class="stat yellow"><b>${counts.expiring}</b><span>Vencendo em 7 dias</span></div>
      <div class="stat red"><b>${counts.expired}</b><span>Vencidos</span></div>
      <div class="stat purple"><b>${counts.blocked}</b><span>Bloqueados</span></div>
    </div>
    <div class="actions">
      <a class="btn" href="/admin/devices/new">+ Cadastrar aparelho</a>
      <a class="btn blue" href="/admin/devices">Ver todos os clientes</a>
    </div>
  </div>
  ${expiringSoon.length ? `<div class="card"><h2>⏰ Vencendo nos próximos 7 dias</h2>
    <table><tr><th>Cliente</th><th>Validade</th><th></th></tr>
    ${expiringSoon.map((d) => `<tr><td>${esc(d.name)}<div class="muted mono">${esc(formatDeviceId(d.deviceId))}</div></td>
      <td>${esc(formatDateBR(d.expiresAt))} <span class="muted">(${daysUntil(d.expiresAt) === 0 ? 'hoje' : 'em ' + daysUntil(d.expiresAt) + ' dia(s)'})</span></td>
      <td><a href="/admin/devices/${esc(d.id)}/edit">Renovar</a></td></tr>`).join('')}
    </table></div>` : ''}
  <div class="card"><h2>🕘 Últimos acessos / sincronizações</h2>
    ${recent.length ? `<table><tr><th>Cliente</th><th>Última sincronização</th><th class="hide">IP</th><th>Resultado</th><th class="hide">Vezes</th></tr>
    ${recent.map((d) => `<tr><td>${esc(d.name)}<div class="muted mono">${esc(formatDeviceId(d.deviceId))}</div></td>
      <td>${esc(formatDateTimeBR(d.lastSyncAt))}</td><td class="hide mono">${esc(d.lastIp || '—')}</td>
      <td>${esc(syncLabels[d.lastStatus] || d.lastStatus || '—')}</td><td class="hide">${esc(d.syncCount || 0)}</td></tr>`).join('')}
    </table>` : '<p class="muted">Nenhum aparelho sincronizou ainda. Quando o cliente apertar “Já cadastrei, atualizar” na TV, o acesso aparece aqui.</p>'}
  </div>`, session);
}

function bannerPage(session, flash, errors, values) {
  const current = normalizeBanner(db.banner);
  const v = values || current || { imageUrl: '', title: '', link: '' };
  return layout('Banner do aplicativo', `
  ${flashHtml(flash)}
  ${errorsHtml(errors)}
  <div class="card"><h2>🖼 Banner do aplicativo</h2>
    <p class="muted">Essa imagem aparece grande no topo da tela inicial do TIGER VISION em todas as TVs.
    Cole o endereço (URL) de uma imagem larga, de preferência <strong>1920×600</strong> ou parecido (JPG/PNG/WebP).
    Depois de salvar, peça para apertar <strong>Sincronizar</strong> no aplicativo (ou fechar e abrir).</p>
    ${current ? `<p><strong>Banner atual:</strong></p>
    <img src="${esc(current.imageUrl)}" alt="Banner atual" style="width:100%;max-height:260px;object-fit:cover;border-radius:14px;border:1px solid rgba(255,255,255,.2)">
    ${current.title ? `<p class="muted">Título: ${esc(current.title)}</p>` : ''}` :
    '<p class="muted">Nenhum banner configurado: o aplicativo mostra o banner padrão com o tigre neon.</p>'}
    <form method="post" action="/admin/banner">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <label for="imageUrl">URL da imagem do banner</label>
      <input type="url" id="imageUrl" name="imageUrl" value="${esc(v.imageUrl || '')}"
        placeholder="https://exemplo.com/banner.jpg" maxlength="2048">
      <label for="title">Título sobre o banner (opcional)</label>
      <input type="text" id="title" name="title" value="${esc(v.title || '')}"
        placeholder="Ex.: Promoção de lançamento" maxlength="120">
      <label for="link">Link ao apertar OK no banner (opcional)</label>
      <input type="url" id="link" name="link" value="${esc(v.link || '')}"
        placeholder="https://..." maxlength="2048">
      <div class="actions">
        <button class="btn" type="submit" name="action" value="save">Salvar banner</button>
        <button class="btn ghost" type="submit" name="action" value="clear">Remover banner</button>
        <a class="btn blue" href="/admin">Voltar</a>
      </div>
    </form>
  </div>`, session);
}


function metaPage(session, flash, errors, query) {
  const q = query || {};
  const title = String(q.title||''); const year = String(q.year||'');
  const type = q.type === 'series' ? 'series' : 'movie';
  const entry = title ? (db.metadata[metaKey(title,year,type)] || db.metadata[metaKey(title,'',type)]) : null;
  const v = entry || { title, year, type, plot:'',cast:'',director:'',genre:'',duration:'',rating:'',poster:'',backdrop:'' };
  const entries = Object.entries(db.metadata||{})
    .sort((a,b)=>String(b[1].updatedAt||'').localeCompare(String(a[1].updatedAt||''))).slice(0,50);
  const srcLabel = { manual:'✍️ Manual (você)', tvmaze:'📺 TVMaze (automático)', tmdb:'🎞 TMDB (automático)' };
  return layout('Informações / Sinopses', `
  ${flashHtml(flash)}${errorsHtml(errors)}
  <div class="card"><h2>🎬 Informações / Sinopses</h2>
    <p class="muted">Este é o <strong>sistema próprio de informações</strong> do TIGER VISION: quando a lista do cliente
    não traz sinopse/elenco, o aplicativo pergunta aqui e completa a tela padrão streaming.
    Séries são buscadas automaticamente no <strong>TVMaze (grátis, sem chave)</strong>.
    Filmes usam o <strong>TMDB</strong> ${TMDB_API_KEY ? '— chave configurada ✅' : '— <strong>sem chave ainda</strong> (opcional e grátis: crie em themoviedb.org e coloque <span class="mono">TMDB_API_KEY</span> nas variáveis do Railway)'}.
    O que você salvar aqui na mão <strong>vale mais</strong> que o automático. Nada é inventado: cada registro mostra a fonte.</p>
    <form method="get" action="/admin/meta">
      <label>Título (como aparece na lista)</label>
      <div class="searchrow"><input type="search" name="title" value="${esc(title)}" placeholder="Ex.: Dhurandhar A Vingança">
      <input type="text" name="year" value="${esc(year)}" placeholder="Ano" maxlength="4" style="max-width:110px">
      <select name="type" style="max-width:170px"><option value="movie"${type==='movie'?' selected':''}>Filme</option><option value="series"${type==='series'?' selected':''}>Série</option></select>
      <button class="btn" type="submit">Buscar</button></div>
    </form>
    ${title ? `<p class="muted">${entry ? 'Registro encontrado — fonte: <strong>'+esc(srcLabel[entry.source]||entry.source)+'</strong>' : 'Nenhum registro ainda para esse título. Preencha e salve, ou deixe o aplicativo buscar automaticamente.'}</p>
    <form method="post" action="/admin/meta">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <label>Título</label><input type="text" name="title" value="${esc(v.title||title)}" maxlength="200" required>
      <label>Tipo</label><select name="type"><option value="movie"${v.type==='movie'?' selected':''}>Filme</option><option value="series"${v.type==='series'?' selected':''}>Série</option></select>
      <label>Ano</label><input type="text" name="year" value="${esc(v.year||year)}" maxlength="4" placeholder="2026">
      <label>Sinopse</label><textarea name="plot" maxlength="4000">${esc(v.plot||'')}</textarea>
      <label>Elenco (atores, separados por vírgula)</label><input type="text" name="cast" value="${esc(v.cast||'')}" maxlength="600">
      <label>Direção</label><input type="text" name="director" value="${esc(v.director||'')}" maxlength="600">
      <label>Gênero</label><input type="text" name="genre" value="${esc(v.genre||'')}" maxlength="600" placeholder="Ação, Drama">
      <label>Duração</label><input type="text" name="duration" value="${esc(v.duration||'')}" maxlength="60" placeholder="2h 10min">
      <label>Nota</label><input type="text" name="rating" value="${esc(v.rating||'')}" maxlength="10" placeholder="7.5">
      <label>URL do pôster (opcional)</label><input type="text" name="poster" value="${esc(v.poster||'')}" maxlength="2048">
      <label>URL do fundo/backdrop (opcional)</label><input type="text" name="backdrop" value="${esc(v.backdrop||'')}" maxlength="2048">
      <div class="actions"><button class="btn" type="submit" name="action" value="save">Salvar informações</button>
      ${entry ? '<button class="btn danger" type="submit" name="action" value="delete">Excluir registro</button>' : ''}</div>
    </form>` : ''}
  </div>
  <div class="card"><h2>📣 Aviso / programação</h2>
    <p class="muted">Texto curto de programação ou aviso do seu trabalho, guardado no sistema e enviado ao aplicativo junto do banner.</p>
    <form method="post" action="/admin/meta/notice">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <textarea name="notice" maxlength="500" placeholder="Ex.: Sábado tem estreia...">${esc(db.notice||'')}</textarea>
      <div class="actions"><button class="btn" type="submit">Salvar aviso</button></div>
    </form>
  </div>
  <div class="card"><h2>⏳ Baixando por pasta (cartão por cartão)</h2>
    <p class="muted">Quando alguém abre uma pasta de filmes/séries no aplicativo (ex.: Terror, Ação, Amazon Prime),
    os títulos daquela pasta entram numa fila aqui e o painel baixa as informações em segundo plano, um por um.
    Assim o catálogo vai ficando completo antes mesmo de o cliente abrir cada título.</p>
    <p><strong>Na fila agora:</strong> ${metaQueue.length} &nbsp;·&nbsp;
    <strong>Já processados:</strong> ${metaQueueStats.done} &nbsp;·&nbsp;
    <strong>Encontrados:</strong> ${metaQueueStats.found} &nbsp;·&nbsp;
    <strong>Já tinham:</strong> ${metaQueueStats.skippedCached}${TMDB_API_KEY ? '' : ' &nbsp;·&nbsp; <strong>Filmes aguardando chave TMDB:</strong> ' + metaQueueStats.skippedNoKey}</p>
  </div>
  <div class="card"><h2>🗂 Registros guardados (${Object.keys(db.metadata||{}).length})</h2>
    ${entries.length ? `<table><tr><th>Título</th><th>Tipo</th><th>Fonte</th><th></th></tr>
    ${entries.map(([k,e])=>`<tr><td>${esc(e.title)} ${e.year?'('+esc(e.year)+')':''}</td><td>${e.type==='series'?'Série':'Filme'}</td><td>${esc(srcLabel[e.source]||e.source)}</td>
    <td><a href="/admin/meta?title=${encodeURIComponent(e.title)}&year=${esc(e.year)}&type=${esc(e.type)}">Editar</a></td></tr>`).join('')}</table>`
    : '<p class="muted">Nenhum registro ainda. Quando um cliente abrir uma sinopse que a lista não traz, o sistema busca e guarda aqui.</p>'}
  </div>`, session);
}

function backupPage(session, flash, errors) {
  const backups = listBackups();
  const kb = (n) => Math.max(1, Math.round(n / 1024)) + ' KB';
  return layout('Backup', `
  ${flashHtml(flash)}
  ${errorsHtml(errors)}
  <div class="card"><h2>🔒 Backup dos cadastros</h2>
    <p class="muted">O backup guarda <strong>todos os clientes/aparelhos, validades e listas</strong>
    (as listas continuam <strong>criptografadas</strong>, do mesmo jeito que ficam no servidor).
    Guarde o arquivo num lugar seguro, fora do servidor — por exemplo, no seu celular ou e-mail.
    Quem tiver esse arquivo <strong>não</strong> consegue ler as senhas das listas sem a chave do servidor.</p>
    <form method="post" action="/admin/backup/download">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <div class="actions"><button class="btn" type="submit">⬇ Baixar backup agora</button></div>
    </form>
    <p class="muted">Aparelhos cadastrados agora: <strong>${db.devices.length}</strong></p>
  </div>
  <div class="card"><h2>🗓 Backup automático diário</h2>
    <p class="muted">Todo dia o servidor guarda sozinho uma cópia dos cadastros (mantém as últimas 7).
    Isso protege contra erro ou exclusão acidental. Para proteger também se o servidor sair do ar,
    baixe o backup acima de vez em quando e guarde fora daqui.</p>
    ${backups.length ? `<table><tr><th>Cópia automática</th><th>Tamanho</th></tr>
    ${backups.map((b) => `<tr><td class="mono">${esc(b.name)}</td><td>${kb(b.size)}</td></tr>`).join('')}
    </table>` : '<p class="muted">Nenhuma cópia automática ainda — a primeira é criada hoje.</p>'}
  </div>
  <div class="card"><h2>♻ Restaurar backup</h2>
    <p class="muted">Use só se precisar recuperar os cadastros. Escolha o arquivo de backup que você baixou
    (nome parecido com <span class="mono">tiger-vision-backup-AAAA-MM-DD.json</span>).
    <strong>Atenção:</strong> os cadastros atuais serão substituídos pelos do arquivo.
    Antes de restaurar, o servidor guarda uma cópia de segurança do estado atual.</p>
    <form method="post" action="/admin/backup/restore" enctype="multipart/form-data">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <label for="backupFile">Arquivo de backup (.json)</label>
      <input type="file" id="backupFile" name="backupFile" accept=".json,application/json" required>
      <label style="font-weight:400"><input type="checkbox" name="confirm" value="sim" required>
      Entendo que os cadastros atuais serão substituídos pelos do arquivo.</label>
      <div class="actions"><button class="btn danger" type="submit">Restaurar backup</button>
      <a class="btn blue" href="/admin">Voltar</a></div>
    </form>
  </div>`, session);
}

function devicesPage(session, query, page, flash) {
  const q = String(query || '').trim();
  const qLower = q.toLowerCase();
  const qCanonical = normalizeDeviceId(q);
  const qDigits = q.replace(/\D/g, '');
  let list = [...db.devices].sort((a, b) => a.name.localeCompare(b.name, 'pt-BR'));
  if (q) {
    list = list.filter((d) =>
      d.name.toLowerCase().includes(qLower) ||
      (qCanonical.length >= 2 && d.deviceId.includes(qCanonical)) ||
      (qDigits.length >= 3 && String(d.whatsapp || '').replace(/\D/g, '').includes(qDigits)));
  }
  const perPage = 50;
  const totalPages = Math.max(1, Math.ceil(list.length / perPage));
  const current = Math.min(Math.max(1, page || 1), totalPages);
  const pageItems = list.slice((current - 1) * perPage, current * perPage);
  const pager = totalPages > 1 ? `<div class="actions">
    ${current > 1 ? `<a class="btn ghost small" href="/admin/devices?q=${encodeURIComponent(q)}&page=${current - 1}">← Anterior</a>` : ''}
    <span class="muted" style="align-self:center">Página ${current} de ${totalPages}</span>
    ${current < totalPages ? `<a class="btn ghost small" href="/admin/devices?q=${encodeURIComponent(q)}&page=${current + 1}">Próxima →</a>` : ''}
  </div>` : '';

  return layout('Clientes / aparelhos', `
  ${flashHtml(flash)}
  <div class="card"><h2>👥 Clientes / aparelhos (${list.length})</h2>
    <form method="get" action="/admin/devices" class="searchrow">
      <input type="search" name="q" value="${esc(q)}" placeholder="Buscar por nome, Device ID ou WhatsApp">
      <button class="btn blue" type="submit">Buscar</button>
      ${q ? '<a class="btn ghost" href="/admin/devices">Limpar</a>' : ''}
      <a class="btn" href="/admin/devices/new">+ Novo</a>
    </form>
    ${pageItems.length ? `<div style="overflow-x:auto"><table>
      <tr><th>Cliente</th><th>Status</th><th>Validade</th><th class="hide">Lista</th><th class="hide">Última sincronização</th><th>Ações</th></tr>
      ${pageItems.map((d) => `<tr>
        <td><strong>${esc(d.name)}</strong>
          <div class="muted mono">${esc(formatDeviceId(d.deviceId))}</div>
          ${d.whatsapp ? `<div class="muted">📱 ${esc(d.whatsapp)}</div>` : ''}</td>
        <td>${statusBadge(d)}</td>
        <td>${esc(formatDateBR(d.expiresAt))}</td>
        <td class="hide">${esc(playlistSummary(d).label)}</td>
        <td class="hide">${esc(formatDateTimeBR(d.lastSyncAt))}</td>
        <td><div class="actions" style="margin:0">
          <a class="btn ghost small" href="/admin/devices/${esc(d.id)}/edit">Editar</a>
          <form method="post" action="/admin/devices/${esc(d.id)}/block">
            <input type="hidden" name="csrf" value="${esc(session.csrf)}">
            <input type="hidden" name="blocked" value="${d.blocked ? '0' : '1'}">
            <button class="btn ${d.blocked ? 'blue' : 'ghost'} small" type="submit">${d.blocked ? 'Desbloquear' : 'Bloquear'}</button>
          </form>
          <a class="btn danger small" href="/admin/devices/${esc(d.id)}/delete">Excluir</a>
        </div></td></tr>`).join('')}
    </table></div>${pager}`
    : `<p class="muted">${q ? 'Nenhum aparelho encontrado para essa busca.' : 'Nenhum aparelho cadastrado ainda. Clique em “+ Novo” quando o cliente enviar o Device ID e a Device Key.'}</p>`}
  </div>`, session);
}

/* values: campos não secretos para repovoar o formulário em caso de erro. */
function deviceFormPage(session, { existing, values, errors }) {
  const isEdit = Boolean(existing);
  const v = values || {};
  const summary = existing ? playlistSummary(existing) : null;
  const selectedType = v.playlistType || (existing && existing.playlist ? existing.playlist.type : 'none');
  const action = isEdit ? `/admin/devices/${esc(existing.id)}` : '/admin/devices';
  const radio = (value, label) =>
    `<label><input type="radio" name="playlistType" value="${value}"${selectedType === value ? ' checked' : ''}> ${label}</label>`;

  return layout(isEdit ? 'Editar aparelho' : 'Novo aparelho', `
  <div class="card"><h2>${isEdit ? '✏️ Editar aparelho' : '➕ Cadastrar aparelho'}</h2>
    ${errorsHtml(errors)}
    ${isEdit ? `<p>${statusBadge(existing)} <span class="muted">Cadastrado em ${esc(formatDateTimeBR(existing.createdAt))} ·
      Última sincronização: ${esc(formatDateTimeBR(existing.lastSyncAt))} (${esc(existing.syncCount || 0)} vez(es))</span></p>` : ''}
    <form method="post" action="${action}">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <label for="name">Nome do cliente *</label>
      <input type="text" id="name" name="name" maxlength="120" required value="${esc(v.name ?? (existing ? existing.name : ''))}">
      <label for="whatsapp">WhatsApp <small>(opcional, ex.: 47 99999-9999)</small></label>
      <input type="tel" id="whatsapp" name="whatsapp" maxlength="24" value="${esc(v.whatsapp ?? (existing ? existing.whatsapp || '' : ''))}">
      <label for="deviceId">Device ID / MAC * <small>(digite só as letras e números — os “:” entram sozinhos; pode colar como aparece na TV)</small></label>
      <input type="text" id="deviceId" name="deviceId" maxlength="23" required class="mono"
        inputmode="text" autocapitalize="characters" autocorrect="off" autocomplete="off" spellcheck="false"
        placeholder="Ex.: AA:BB:CC:DD:EE:FF" value="${esc(v.deviceId ?? (existing ? formatDeviceId(existing.deviceId) : ''))}">
      <script>${DEVICE_ID_MASK_SCRIPT}</script>
      <label for="deviceKey">Device Key ${isEdit ? '<small>(deixe vazio para manter a atual; preencha só para trocar)</small>' : '*'}</label>
      <input type="text" id="deviceKey" name="deviceKey" maxlength="128" autocomplete="off"
        placeholder="${isEdit ? '•••••••• (cadastrada — vazio mantém)' : 'Cole a Device Key que o cliente enviou'}">
      <label for="expiresAt">Validade (assinatura até) *</label>
      <input type="date" id="expiresAt" name="expiresAt" required value="${esc(v.expiresAt ?? (existing ? existing.expiresAt : ''))}">
      <label for="notes">Observações <small>(opcional)</small></label>
      <textarea id="notes" name="notes" maxlength="1000">${esc(v.notes ?? (existing ? existing.notes || '' : ''))}</textarea>
      <label><input type="checkbox" name="blocked" value="on"${(v.blocked ?? (existing && existing.blocked)) ? ' checked' : ''}>
        Aparelho bloqueado <small>(o cliente não consegue sincronizar)</small></label>

      <fieldset><legend>📺 Lista do cliente</legend>
        ${summary ? `<p class="muted">Atual: <strong>${esc(summary.label)}</strong>. Por segurança, a URL/senha completa nunca é mostrada de volta.</p>` : ''}
        <div class="radio-row">
          ${radio('none', 'Nenhuma (remover lista)')}
          ${radio('m3u', 'M3U (URL)')}
          ${radio('xtream', 'Xtream (servidor/usuário/senha)')}
        </div>
        <label for="m3uUrl">URL M3U ${isEdit ? '<small>(vazio mantém a atual, se já for M3U)</small>' : ''}</label>
        <input type="text" id="m3uUrl" name="m3uUrl" maxlength="2048" autocomplete="off"
          placeholder="https://servidor.exemplo/get.php?username=...&amp;password=...&amp;type=m3u_plus">
        <label for="xtreamServer">Servidor Xtream ${isEdit ? '<small>(vazio mantém o atual)</small>' : ''}</label>
        <input type="text" id="xtreamServer" name="xtreamServer" maxlength="512" autocomplete="off"
          placeholder="http://servidor.exemplo:8080">
        <label for="xtreamUsername">Usuário Xtream ${isEdit ? '<small>(vazio mantém o atual)</small>' : ''}</label>
        <input type="text" id="xtreamUsername" name="xtreamUsername" maxlength="256" autocomplete="off">
        <label for="xtreamPassword">Senha Xtream ${isEdit ? '<small>(vazio mantém a atual)</small>' : ''}</label>
        <input type="password" id="xtreamPassword" name="xtreamPassword" maxlength="256" autocomplete="new-password">
        <p class="muted">Preencha só os campos do tipo escolhido. As credenciais ficam criptografadas no servidor.</p>
      </fieldset>

      <div class="actions">
        <button class="btn" type="submit">${isEdit ? 'Salvar alterações' : 'Cadastrar aparelho'}</button>
        <a class="btn ghost" href="/admin/devices">Voltar</a>
      </div>
    </form>
  </div>`, session);
}

function deletePage(session, device) {
  return layout('Excluir aparelho', `
  <div class="card loginbox"><h2>🗑️ Excluir aparelho?</h2>
    <p>Você vai excluir <strong>${esc(device.name)}</strong>
    (<span class="mono">${esc(formatDeviceId(device.deviceId))}</span>), validade ${esc(formatDateBR(device.expiresAt))}.</p>
    <p class="muted">A TV desse cliente deixará de sincronizar. Essa ação não tem desfazer.</p>
    <form method="post" action="/admin/devices/${esc(device.id)}/delete">
      <input type="hidden" name="csrf" value="${esc(session.csrf)}">
      <div class="actions">
        <button class="btn danger" type="submit">Sim, excluir</button>
        <a class="btn ghost" href="/admin/devices">Cancelar</a>
      </div>
    </form>
  </div>`, session);
}

/* ------------------------------------------------------------------ */
/* Validação do formulário de aparelho                                */
/* ------------------------------------------------------------------ */
function validateXtream(data, errors) {
  let server = String(data.server || '').trim().replace(/\/+$/, '');
  const username = String(data.username || '').trim();
  const password = String(data.password || '').trim();
  if (!server) errors.push('Informe o servidor Xtream.');
  else if (/\s/.test(server) || server.length > 512) errors.push('Servidor Xtream inválido (sem espaços, até 512 caracteres).');
  else {
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(server)) server = 'http://' + server;
    try {
      const u = new URL(server);
      if (!['http:', 'https:'].includes(u.protocol) || !u.hostname) throw new Error('bad');
    } catch { errors.push('Servidor Xtream inválido. Ex.: http://servidor.exemplo:8080'); }
  }
  if (!username) errors.push('Informe o usuário Xtream.');
  if (username.length > 256) errors.push('Usuário Xtream muito longo.');
  if (!password) errors.push('Informe a senha Xtream.');
  if (password.length > 256) errors.push('Senha Xtream muito longa.');
  return { server, username, password };
}

function parseDeviceForm(form, existing) {
  const errors = [];
  const get = (name) => String(form.get(name) ?? '');
  const values = {
    name: get('name').trim().replace(/\s+/g, ' '),
    whatsapp: get('whatsapp').trim(),
    deviceId: get('deviceId').trim(),
    expiresAt: get('expiresAt').trim(),
    notes: get('notes').trim(),
    blocked: form.get('blocked') === 'on',
    playlistType: get('playlistType').trim(),
  };
  const deviceKey = get('deviceKey').trim();
  const canonical = normalizeDeviceId(values.deviceId);

  if (!values.name) errors.push('Informe o nome do cliente.');
  if (values.name.length > 120) errors.push('Nome muito longo (máximo 120 caracteres).');
  if (values.whatsapp) {
    const digits = values.whatsapp.replace(/\D/g, '');
    if (!/^[+()\-.\s\d]+$/.test(values.whatsapp) || digits.length < 8 || digits.length > 15) {
      errors.push('WhatsApp inválido. Ex.: 47 99999-9999.');
    }
  }
  if (!canonical || canonical.length < 4 || canonical.length > 64) {
    errors.push('Device ID/MAC inválido: confira o código que aparece na TV do cliente.');
  }
  const duplicate = db.devices.find((d) => d.deviceId === canonical && (!existing || d.id !== existing.id));
  if (canonical && duplicate) {
    errors.push(`Esse Device ID já está cadastrado para “${duplicate.name}”. Edite aquele aparelho em vez de cadastrar de novo.`);
  }
  if (!existing && !deviceKey) errors.push('Informe a Device Key que o cliente enviou.');
  if (deviceKey && (deviceKey.length < 4 || deviceKey.length > 128)) {
    errors.push('Device Key inválida (entre 4 e 128 caracteres).');
  }
  if (!isValidDateString(values.expiresAt)) errors.push('Informe uma data de validade válida.');
  if (values.notes.length > 1000) errors.push('Observações muito longas (máximo 1000 caracteres).');
  if (!['none', 'm3u', 'xtream'].includes(values.playlistType)) {
    errors.push('Escolha o tipo de lista: nenhuma, M3U ou Xtream.');
    values.playlistType = 'none';
  }

  // Lista: campo vazio na edição mantém a atual; tipo "nenhuma" remove.
  let playlist = null;
  if (values.playlistType === 'm3u') {
    const url = get('m3uUrl').trim();
    if (url) {
      let ok = url.length <= 2048 && !/\s/.test(url);
      if (ok) {
        try {
          const u = new URL(url);
          ok = ['http:', 'https:'].includes(u.protocol) && Boolean(u.hostname);
        } catch { ok = false; }
      }
      if (!ok) errors.push('URL M3U inválida: precisa começar com http:// ou https:// e não ter espaços.');
      else playlist = { type: 'm3u', enc: encryptJson({ url }) };
    } else if (existing && existing.playlist && existing.playlist.type === 'm3u') {
      playlist = structuredClone(existing.playlist);
    } else {
      errors.push('Informe a URL M3U do cliente (ou escolha outro tipo de lista).');
    }
  } else if (values.playlistType === 'xtream') {
    const provided = {
      server: get('xtreamServer').trim(),
      username: get('xtreamUsername').trim(),
      password: get('xtreamPassword').trim(),
    };
    const anyProvided = provided.server || provided.username || provided.password;
    if (!anyProvided && existing && existing.playlist && existing.playlist.type === 'xtream') {
      playlist = structuredClone(existing.playlist);
    } else {
      let merged = provided;
      if (existing && existing.playlist && existing.playlist.type === 'xtream') {
        // Edição parcial: campo vazio mantém o valor atual de cada campo.
        try {
          const current = decryptJson(existing.playlist.enc);
          merged = {
            server: provided.server || current.server,
            username: provided.username || current.username,
            password: provided.password || current.password,
          };
        } catch {
          errors.push('Não foi possível ler a lista Xtream atual (confira a ENCRYPTION_KEY). Preencha servidor, usuário e senha para substituir.');
        }
      }
      const before = errors.length;
      const clean = validateXtream(merged, errors);
      if (errors.length === before) playlist = { type: 'xtream', enc: encryptJson(clean) };
    }
  }

  return { errors, values, canonical, deviceKey, playlist };
}

/* ------------------------------------------------------------------ */
/* API JSON consumida pelo aplicativo (contrato fixo)                 */
/* ------------------------------------------------------------------ */
async function handleSync(req, res) {
  let payload;
  try {
    const raw = await readBody(req);
    payload = JSON.parse(raw || '{}');
  } catch (err) {
    if (err.code === 'BODY_TOO_LARGE') {
      return sendJson(res, 413, { ok: false, status: 'too_large', message: 'Requisição muito grande.' });
    }
    return sendJson(res, 400, { ok: false, status: 'bad_request', message: 'Requisição inválida.' });
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return sendJson(res, 400, { ok: false, status: 'bad_request', message: 'Requisição inválida.' });
  }
  const deviceIdRaw = typeof payload.deviceId === 'string' ? payload.deviceId : '';
  const deviceKey = typeof payload.deviceKey === 'string' ? payload.deviceKey.trim() : '';
  const macRaw = typeof payload.mac === 'string' ? payload.mac : '';
  const canonical = normalizeDeviceId(deviceIdRaw);
  const canonicalMac = normalizeDeviceId(macRaw);
  const ip = clientIp(req);

  if (syncRateLimited(`${ip}|${canonical || deviceIdRaw.slice(0, 32)}`)) {
    return sendJson(res, 429, {
      ok: false, status: 'rate_limited',
      message: 'Muitas tentativas. Aguarde um pouco e tente de novo.',
    }, { 'Retry-After': '60' });
  }

  const notFound = () => sendJson(res, 404, {
    ok: false, status: 'not_found',
    message: 'Aparelho não cadastrado. Envie o Device ID e a Device Key para o suporte ativar.',
  });

  if (!canonical || !deviceKey) return notFound();

  // Busca pelo Device ID; se não casar, tenta pelo MAC informado.
  let device = db.devices.find((d) => d.deviceId === canonical);
  if (!device && canonicalMac) device = db.devices.find((d) => d.deviceId === canonicalMac);
  // Resposta genérica: não revela se o aparelho existe ou se a chave errou.
  if (!device || !deviceKeyMatches(device, deviceKey)) return notFound();

  const status = device.blocked ? 'blocked'
    : (daysUntil(device.expiresAt) < 0 ? 'expired' : 'active');

  // Registra a sincronização do aparelho conhecido (chave correta).
  await mutate((data) => {
    const target = data.devices.find((d) => d.id === device.id);
    if (!target) return;
    target.lastSyncAt = new Date().toISOString();
    target.lastIp = ip;
    target.syncCount = (target.syncCount || 0) + 1;
    target.lastStatus = status;
  });
  const fresh = db.devices.find((d) => d.id === device.id) || device;

  if (status === 'blocked') {
    return sendJson(res, 403, {
      ok: false, status: 'blocked',
      message: 'Seu acesso foi bloqueado. Fale com o suporte.',
    });
  }
  if (status === 'expired') {
    return sendJson(res, 403, {
      ok: false, status: 'expired',
      message: 'Sua assinatura venceu. Fale com o suporte para renovar.',
    });
  }

  let playlist = null;
  if (fresh.playlist) {
    try {
      const data = decryptJson(fresh.playlist.enc);
      if (fresh.playlist.type === 'm3u') playlist = { type: 'm3u', url: data.url };
      else if (fresh.playlist.type === 'xtream') {
        playlist = { type: 'xtream', server: data.server, username: data.username, password: data.password };
      }
    } catch (err) {
      console.error('Erro ao descriptografar a lista de um aparelho (confira a ENCRYPTION_KEY):', err.message);
      return sendJson(res, 500, {
        ok: false, status: 'server_error',
        message: 'Erro interno do servidor. Fale com o suporte.',
      });
    }
  }

  return sendJson(res, 200, {
    ok: true,
    status: 'active',
    expiresAt: fresh.expiresAt,
    customerName: fresh.name,
    playlist,
  });
}

/* ------------------------------------------------------------------ */
/* Rotas                                                              */
/* ------------------------------------------------------------------ */
function readRawBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limit) { const e = new Error('body_too_large'); e.code = 'BODY_TOO_LARGE'; req.resume(); reject(e); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
function parseMultipart(buffer, contentType) {
  const m = /boundary=(.+)$/.exec(String(contentType || ''));
  if (!m) return null;
  const boundary = Buffer.from('--' + m[1].trim().replace(/^"|"$/g, ''));
  const fields = {}; let file = null;
  let start = buffer.indexOf(boundary);
  while (start !== -1) {
    start += boundary.length;
    if (buffer[start] === 45 && buffer[start + 1] === 45) break;
    if (buffer[start] === 13 && buffer[start + 1] === 10) start += 2;
    const headerEnd = buffer.indexOf('\r\n\r\n', start);
    if (headerEnd === -1) break;
    const headers = buffer.slice(start, headerEnd).toString('utf8');
    const next = buffer.indexOf(boundary, headerEnd + 4);
    if (next === -1) break;
    let body = buffer.slice(headerEnd + 4, next);
    if (body.length >= 2 && body[body.length - 2] === 13 && body[body.length - 1] === 10) body = body.slice(0, -2);
    const nameM = /name="([^"]+)"/.exec(headers);
    const fileM = /filename="([^"]*)"/.exec(headers);
    if (nameM && fileM && fileM[1]) file = { filename: fileM[1], data: body };
    else if (nameM) fields[nameM[1]] = body.toString('utf8');
    start = next;
  }
  return { fields, file };
}
async function parseForm(req) {
  const raw = await readBody(req);
  return new URLSearchParams(raw);
}

function requireAuth(req, res) {
  const session = getSession(req);
  if (!session) { redirect(res, '/login'); return null; }
  return session;
}

async function handlePanelPost(req, res, session, action) {
  if (!originMatchesHost(req)) {
    return sendHtml(res, 403, layout('Acesso negado',
      '<div class="card"><h2>⛔ Requisição recusada</h2><p>Origem não confere. Volte ao painel e tente de novo.</p></div>', session));
  }
  let form;
  try { form = await parseForm(req); }
  catch (err) {
    if (err.code === 'BODY_TOO_LARGE') {
      return sendHtml(res, 413, layout('Muito grande',
        '<div class="card"><h2>Requisição muito grande</h2><p>Confira os campos e tente de novo.</p></div>', session));
    }
    throw err;
  }
  if (!validSessionCsrf(session, form.get('csrf'))) {
    return sendHtml(res, 403, layout('Sessão expirada',
      '<div class="card"><h2>⛔ Formulário expirado</h2><p>Por segurança, volte ao painel, recarregue a página e envie de novo.</p><div class="actions"><a class="btn" href="/admin">Voltar ao painel</a></div></div>', session));
  }
  return action(form);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    const pathname = url.pathname.replace(/\/+$/, '') || '/';
    const method = req.method || 'GET';

    if (pathname === '/health') {
      if (method !== 'GET') return sendJson(res, 405, { ok: false, status: 'method_not_allowed', message: 'Método não permitido.' });
      return sendJson(res, 200, { ok: true, service: 'tiger-vision', time: new Date().toISOString() });
    }

    if (pathname === '/api/banner') {
      if (method !== 'GET') return sendJson(res, 405, { ok: false, status: 'method_not_allowed', message: 'Método não permitido.' });
      return sendJson(res, 200, { ok: true, banner: normalizeBanner(db.banner), notice: String(db.notice||'') });
    }

    if (pathname === '/api/meta') {
      if (method !== 'GET') return sendJson(res, 405, { ok: false, status: 'method_not_allowed', message: 'Método não permitido.' });
      if (syncRateLimited('meta:' + clientIp(req))) return sendJson(res, 429, { ok: false, status: 'rate_limited', message: 'Muitas consultas. Aguarde um pouco.' });
      const title = String(url.searchParams.get('title') || '').slice(0, 200);
      const year = String(url.searchParams.get('year') || '').slice(0, 4);
      const type = url.searchParams.get('type') === 'series' ? 'series' : 'movie';
      if (!cleanTitle(title)) return sendJson(res, 400, { ok: false, status: 'bad_request', message: 'Informe o título.' });
      const meta = await lookupMeta(title, year, type);
      return sendJson(res, 200, { ok: true, meta: meta || null });
    }

    if (pathname === '/api/meta/queue') {
      if (method !== 'POST') return sendJson(res, 405, { ok: false, status: 'method_not_allowed', message: 'Método não permitido.' });
      if (syncRateLimited('metaqueue:' + clientIp(req))) return sendJson(res, 429, { ok: false, status: 'rate_limited', message: 'Muitas consultas. Aguarde um pouco.' });
      let payload;
      try { payload = JSON.parse((await readBody(req)) || '{}'); }
      catch { return sendJson(res, 400, { ok: false, status: 'bad_request', message: 'Dados inválidos.' }); }
      const result = enqueueMeta(payload.items);
      return sendJson(res, 200, { ok: true, ...result, stats: metaQueueStats });
    }

    if (pathname === '/api/device/sync') {
      if (method !== 'POST') return sendJson(res, 405, { ok: false, status: 'method_not_allowed', message: 'Método não permitido.' });
      return await handleSync(req, res);
    }
    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { ok: false, status: 'not_found', message: 'Rota não encontrada.' });
    }

    if (pathname === '/') {
      return redirect(res, getSession(req) ? '/admin' : '/login');
    }

    if (pathname === '/login') {
      if (method === 'GET') {
        if (getSession(req)) return redirect(res, '/admin');
        const csrf = makeLoginCsrf();
        return sendHtml(res, 200, loginPage(csrf, null), {
          'Set-Cookie': cookieHeader(req, 'tv_login_csrf', csrf, 3600),
        });
      }
      if (method === 'POST') {
        if (!originMatchesHost(req)) {
          return sendHtml(res, 403, loginPage(makeLoginCsrf(), 'Requisição recusada. Recarregue a página e tente de novo.'));
        }
        let form;
        try { form = await parseForm(req); }
        catch (err) {
          if (err.code === 'BODY_TOO_LARGE') return sendHtml(res, 413, loginPage(makeLoginCsrf(), 'Requisição muito grande.'));
          throw err;
        }
        const ip = clientIp(req);
        const blockedMs = loginBlockedFor(ip);
        if (blockedMs > 0) {
          const minutes = Math.ceil(blockedMs / 60000);
          return sendHtml(res, 429,
            loginPage(makeLoginCsrf(), `Muitas tentativas erradas. Aguarde ${minutes} minuto(s) e tente de novo.`),
            { 'Retry-After': String(Math.ceil(blockedMs / 1000)) });
        }
        if (!validLoginCsrf(req, form.get('csrf'))) {
          const csrf = makeLoginCsrf();
          return sendHtml(res, 403, loginPage(csrf, 'Formulário expirado. Tente entrar de novo.'), {
            'Set-Cookie': cookieHeader(req, 'tv_login_csrf', csrf, 3600),
          });
        }
        const password = String(form.get('password') || '');
        const ok = password.length > 0 && password.length <= 512 &&
          await verifyAdminPassword(password);
        if (!ok) {
          const failures = recordLoginFailure(ip);
          // Atraso progressivo: cada erro demora um pouco mais.
          await sleep(Math.min(3000, 300 * Math.max(1, failures)));
          const csrf = makeLoginCsrf();
          const stillBlocked = loginBlockedFor(ip);
          return sendHtml(res, stillBlocked > 0 ? 429 : 401,
            loginPage(csrf, stillBlocked > 0
              ? 'Muitas tentativas erradas. Aguarde alguns minutos e tente de novo.'
              : 'Senha incorreta. Confira e tente de novo.'),
            { 'Set-Cookie': cookieHeader(req, 'tv_login_csrf', csrf, 3600) });
        }
        loginAttempts.delete(ip);
        const cookieValue = createSession();
        return redirect(res, '/admin', {
          'Set-Cookie': [
            cookieHeader(req, 'tv_session', cookieValue, Math.floor(SESSION_TTL_MS / 1000)),
            cookieHeader(req, 'tv_login_csrf', '', 0),
          ],
        });
      }
      return sendHtml(res, 405, layout('Método não permitido', '<div class="card"><h2>Método não permitido</h2></div>', null));
    }

    if (pathname === '/logout' && method === 'POST') {
      const session = requireAuth(req, res);
      if (!session) return;
      return await handlePanelPost(req, res, session, async () => {
        destroySession(req);
        return redirect(res, '/login', {
          'Set-Cookie': cookieHeader(req, 'tv_session', '', 0),
        });
      });
    }

    if (pathname === '/admin' && method === 'GET') {
      const session = requireAuth(req, res);
      if (!session) return;
      return sendHtml(res, 200, overviewPage(session, url.searchParams.get('msg')));
    }

    if (pathname === '/admin/banner' && method === 'GET') {
      const session = requireAuth(req, res);
      if (!session) return;
      return sendHtml(res, 200, bannerPage(session, url.searchParams.get('msg'), [], null));
    }

    if (pathname === '/admin/banner' && method === 'POST') {
      const session = requireAuth(req, res);
      if (!session) return;
      return await handlePanelPost(req, res, session, async (form) => {
        if (form.get('action') === 'clear') {
          await mutate((data) => { data.banner = null; });
          return redirect(res, '/admin/banner?msg=banner_cleared');
        }
        const values = {
          imageUrl: String(form.get('imageUrl') || '').trim(),
          title: String(form.get('title') || '').trim().slice(0, 120),
          link: String(form.get('link') || '').trim(),
        };
        const errors = [];
        const imageUrl = validHttpUrl(values.imageUrl);
        if (!imageUrl) errors.push('Informe uma URL de imagem válida, começando com http:// ou https://.');
        const link = values.link ? validHttpUrl(values.link) : '';
        if (values.link && !link) errors.push('O link opcional precisa começar com http:// ou https://.');
        if (errors.length) {
          return sendHtml(res, 400, bannerPage(session, null, errors, values));
        }
        await mutate((data) => {
          data.banner = { imageUrl, title: values.title, link: link || '',
            updatedAt: new Date().toISOString() };
        });
        return redirect(res, '/admin/banner?msg=banner_saved');
      });
    }

    if (pathname === '/admin/meta' && method === 'GET') {
      const session = requireAuth(req, res); if (!session) return;
      return sendHtml(res, 200, metaPage(session, url.searchParams.get('msg'), [],
        { title: url.searchParams.get('title')||'', year: url.searchParams.get('year')||'', type: url.searchParams.get('type')||'movie' }));
    }
    if (pathname === '/admin/meta' && method === 'POST') {
      const session = requireAuth(req, res); if (!session) return;
      return await handlePanelPost(req, res, session, async (form) => {
        const title = String(form.get('title')||'').trim();
        const year = String(form.get('year')||'').trim();
        const type = form.get('type') === 'series' ? 'series' : 'movie';
        if (!title) return sendHtml(res, 400, metaPage(session, null, ['Informe o título.'], {title,year,type}));
        const key = metaKey(title, year, type);
        if (form.get('action') === 'delete') {
          await mutate((data)=>{ delete data.metadata[key]; delete data.metadata[metaKey(title,'',type)]; });
          return redirect(res, '/admin/meta?msg=meta_deleted');
        }
        const entry = normalizeMetaEntry({ title, year, type, source:'manual',
          plot: form.get('plot'), cast: form.get('cast'), director: form.get('director'),
          genre: form.get('genre'), duration: form.get('duration'), rating: form.get('rating'),
          poster: form.get('poster'), backdrop: form.get('backdrop'), updatedAt: new Date().toISOString() });
        await mutate((data)=>{ data.metadata[key] = entry; });
        return redirect(res, `/admin/meta?msg=meta_saved&title=${encodeURIComponent(title)}&year=${encodeURIComponent(year)}&type=${type}`);
      });
    }
    if (pathname === '/admin/meta/notice' && method === 'POST') {
      const session = requireAuth(req, res); if (!session) return;
      return await handlePanelPost(req, res, session, async (form) => {
        await mutate((data)=>{ data.notice = String(form.get('notice')||'').trim().slice(0,500); });
        return redirect(res, '/admin/meta?msg=notice_saved');
      });
    }

    if (pathname === '/admin/backup' && method === 'GET') {
      const session = requireAuth(req, res);
      if (!session) return;
      return sendHtml(res, 200, backupPage(session, url.searchParams.get('msg'), []));
    }

    if (pathname === '/admin/backup/download' && method === 'POST') {
      const session = requireAuth(req, res);
      if (!session) return;
      return await handlePanelPost(req, res, session, async () => {
        const body = JSON.stringify(db, null, 2) + '\n';
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': `attachment; filename="tiger-vision-backup-${todayString()}.json"`,
          'Content-Length': Buffer.byteLength(body),
        });
        res.end(body);
      });
    }

    if (pathname === '/admin/backup/restore' && method === 'POST') {
      const session = requireAuth(req, res);
      if (!session) return;
      let raw;
      try { raw = await readRawBody(req, 10 * 1024 * 1024); }
      catch (err) {
        if (err.code === 'BODY_TOO_LARGE') {
          return sendHtml(res, 413, backupPage(session, null, ['Arquivo muito grande (limite de 10 MB).']));
        }
        throw err;
      }
      const parsed = parseMultipart(raw, req.headers['content-type']);
      if (!parsed || !validSessionCsrf(session, parsed.fields.csrf)) {
        return sendHtml(res, 403, backupPage(session, null,
          ['Formulário expirado. Recarregue a página e tente de novo.']));
      }
      if (parsed.fields.confirm !== 'sim') {
        return sendHtml(res, 400, backupPage(session, null,
          ['Marque a confirmação para restaurar o backup.']));
      }
      if (!parsed.file || !parsed.file.data.length) {
        return sendHtml(res, 400, backupPage(session, null, ['Escolha o arquivo de backup (.json).']));
      }
      let restored = null;
      try { restored = validateBackup(JSON.parse(parsed.file.data.toString('utf8'))); } catch {}
      if (!restored) {
        return sendHtml(res, 400, backupPage(session, null,
          ['Esse arquivo não é um backup válido do TIGER VISION. Nada foi alterado.']));
      }
      // Cópia de segurança do estado atual antes de substituir.
      try {
        fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        fs.copyFileSync(DATA_FILE, path.join(BACKUP_DIR, `pre-restore-${stamp}.json`));
      } catch (err) { console.error('Cópia pré-restauração falhou:', err.message); }
      await mutate((data) => { data.devices = restored.devices; data.banner = restored.banner; data.metadata = restored.metadata; data.notice = restored.notice; });
      return redirect(res, '/admin/backup?msg=backup_restored');
    }

    if (pathname === '/admin/devices' && method === 'GET') {
      const session = requireAuth(req, res);
      if (!session) return;
      return sendHtml(res, 200, devicesPage(
        session, url.searchParams.get('q') || '',
        Number(url.searchParams.get('page') || 1), url.searchParams.get('msg')));
    }

    if (pathname === '/admin/devices/new' && method === 'GET') {
      const session = requireAuth(req, res);
      if (!session) return;
      return sendHtml(res, 200, deviceFormPage(session, { existing: null, values: {}, errors: [] }));
    }

    if (pathname === '/admin/devices' && method === 'POST') {
      const session = requireAuth(req, res);
      if (!session) return;
      return await handlePanelPost(req, res, session, async (form) => {
        const parsed = parseDeviceForm(form, null);
        if (parsed.errors.length) {
          return sendHtml(res, 400, deviceFormPage(session,
            { existing: null, values: parsed.values, errors: parsed.errors }));
        }
        const now = new Date().toISOString();
        await mutate((data) => {
          if (data.devices.some((d) => d.deviceId === parsed.canonical)) {
            const err = new Error('duplicate'); err.code = 'DUPLICATE'; throw err;
          }
          data.devices.push({
            id: crypto.randomUUID(),
            name: parsed.values.name,
            whatsapp: parsed.values.whatsapp,
            deviceId: parsed.canonical,
            deviceKeyHash: sha256Hex(parsed.deviceKey),
            expiresAt: parsed.values.expiresAt,
            notes: parsed.values.notes,
            blocked: parsed.values.blocked,
            playlist: parsed.playlist,
            createdAt: now,
            updatedAt: now,
            lastSyncAt: null,
            lastIp: null,
            syncCount: 0,
            lastStatus: null,
          });
        }).catch((err) => {
          if (err.code === 'DUPLICATE') {
            return sendHtml(res, 400, deviceFormPage(session, {
              existing: null, values: parsed.values,
              errors: ['Esse Device ID já está cadastrado.'],
            }));
          }
          throw err;
        });
        if (res.writableEnded) return;
        return redirect(res, '/admin/devices?msg=created');
      });
    }

    const deviceMatch = pathname.match(/^\/admin\/devices\/([A-Za-z0-9-]+)(\/(edit|delete|block))?$/);
    if (deviceMatch) {
      const session = requireAuth(req, res);
      if (!session) return;
      const device = db.devices.find((d) => d.id === deviceMatch[1]);
      if (!device) {
        return sendHtml(res, 404, layout('Não encontrado',
          '<div class="card"><h2>Aparelho não encontrado</h2><div class="actions"><a class="btn" href="/admin/devices">Voltar à lista</a></div></div>', session));
      }
      const sub = deviceMatch[3] || '';

      if (sub === 'edit' && method === 'GET') {
        return sendHtml(res, 200, deviceFormPage(session, { existing: device, values: {}, errors: [] }));
      }
      if (sub === 'delete' && method === 'GET') {
        return sendHtml(res, 200, deletePage(session, device));
      }
      if (sub === '' && method === 'POST') {
        return await handlePanelPost(req, res, session, async (form) => {
          const parsed = parseDeviceForm(form, device);
          if (parsed.errors.length) {
            return sendHtml(res, 400, deviceFormPage(session,
              { existing: device, values: parsed.values, errors: parsed.errors }));
          }
          await mutate((data) => {
            const target = data.devices.find((d) => d.id === device.id);
            if (!target) return;
            if (data.devices.some((d) => d.deviceId === parsed.canonical && d.id !== device.id)) {
              const err = new Error('duplicate'); err.code = 'DUPLICATE'; throw err;
            }
            target.name = parsed.values.name;
            target.whatsapp = parsed.values.whatsapp;
            target.deviceId = parsed.canonical;
            if (parsed.deviceKey) target.deviceKeyHash = sha256Hex(parsed.deviceKey);
            target.expiresAt = parsed.values.expiresAt;
            target.notes = parsed.values.notes;
            target.blocked = parsed.values.blocked;
            target.playlist = parsed.playlist;
            target.updatedAt = new Date().toISOString();
          });
          return redirect(res, '/admin/devices?msg=updated');
        });
      }
      if (sub === 'block' && method === 'POST') {
        return await handlePanelPost(req, res, session, async (form) => {
          const blocked = form.get('blocked') === '1';
          await mutate((data) => {
            const target = data.devices.find((d) => d.id === device.id);
            if (target) { target.blocked = blocked; target.updatedAt = new Date().toISOString(); }
          });
          return redirect(res, `/admin/devices?msg=${blocked ? 'blocked' : 'unblocked'}`);
        });
      }
      if (sub === 'delete' && method === 'POST') {
        return await handlePanelPost(req, res, session, async () => {
          await mutate((data) => {
            data.devices = data.devices.filter((d) => d.id !== device.id);
          });
          return redirect(res, '/admin/devices?msg=deleted');
        });
      }
      return sendHtml(res, 405, layout('Método não permitido',
        '<div class="card"><h2>Método não permitido</h2></div>', session));
    }

    // Sem listagem de diretório: qualquer outra rota é 404.
    const session = getSession(req);
    return sendHtml(res, 404, layout('Página não encontrada',
      '<div class="card"><h2>🐯 Página não encontrada</h2><div class="actions"><a class="btn" href="/">Ir para o painel</a></div></div>', session));
  } catch (err) {
    console.error('Erro interno:', err && err.message ? err.message : err);
    if (!res.headersSent) {
      if ((req.url || '').startsWith('/api/')) {
        return sendJson(res, 500, { ok: false, status: 'server_error', message: 'Erro interno do servidor. Fale com o suporte.' });
      }
      return sendHtml(res, 500, layout('Erro interno',
        '<div class="card"><h2>Erro interno</h2><p>Tente de novo. Se continuar, confira os registros do servidor.</p></div>', null));
    }
    res.end();
  }
});

server.headersTimeout = 15000;
server.requestTimeout = 30000;

server.listen(PORT, HOST, () => {
  console.log(`🐯 TIGER VISION rodando em http://${HOST}:${PORT}`);
  console.log(`Painel do administrador: /login  ·  Saúde: /health  ·  API: POST /api/device/sync · GET /api/banner · GET /api/meta`);
  console.log(`Arquivo de dados: ${DATA_FILE}`);
  console.log('Para acesso pela internet, coloque atrás de um domínio com HTTPS (veja o README).');
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    console.log('Encerrando o TIGER VISION...');
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  });
}
