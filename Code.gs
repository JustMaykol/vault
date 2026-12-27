// Vault backend. It only stores and returns encrypted blobs.
const META = 'Meta';
const ITEMS = 'Items';
const CIPHER = /^v1:[A-Za-z0-9+\/=]+$/;
const ID = /^[a-f0-9-]{36}$/;
const WARN_MS = 7 * 86400000;

function doGet(e) {
  let page = HtmlService.createHtmlOutputFromFile('Index');
  // ?demo=1 marks the page so it runs on sample data without calling the server.
  if (e && e.parameter.demo) page = HtmlService.createHtmlOutput(page.getContent().replace('<body>', '<body data-demo>'));
  return page
    .setTitle('Vault')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1');
}

// Creates the "Vault" spreadsheet on first use.
function book_() {
  const props = PropertiesService.getScriptProperties();
  const id = props.getProperty('SHEET_ID');
  if (id) return SpreadsheetApp.openById(id);
  const ss = SpreadsheetApp.create('Vault');
  ss.getSheets()[0].setName(META).appendRow(['salt', 'iterations', 'checkIv', 'check']);
  ss.insertSheet(ITEMS).appendRow(['id', 'iv', 'data', 'updatedAt']);
  props.setProperty('SHEET_ID', ss.getId());
  return ss;
}

function locked_(fn) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try { return fn(book_()); } finally { lock.releaseLock(); }
}

function cipher_(v) {
  if (typeof v !== 'string' || v.length > 45000 || !CIPHER.test(v)) throw new Error('Invalid data');
  return v;
}

// Second step: a 6-digit code from Google Authenticator (TOTP).
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function unbase32_(s) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    value = ((value << 5) | B32.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) { bits -= 8; const b = (value >> bits) & 255; out.push(b > 127 ? b - 256 : b); }
  }
  return out;
}

function totp_(secret, step) {
  const msg = [0, 0, 0, 0, (step >>> 24) & 255, (step >>> 16) & 255, (step >>> 8) & 255, step & 255]
    .map(function (b) { return b > 127 ? b - 256 : b; });
  const h = Utilities.computeHmacSignature(Utilities.MacAlgorithm.HMAC_SHA_1, msg, unbase32_(secret));
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | ((h[o + 1] & 255) << 16) | ((h[o + 2] & 255) << 8) | (h[o + 3] & 255);
  return ('000000' + (n % 1000000)).slice(-6);
}

// Checks a code, blocks reuse and slows down guessing. Returns a session token.
function check_(secret, code) {
  const cache = CacheService.getScriptCache();
  const props = PropertiesService.getScriptProperties();
  const fails = Number(cache.get('fails') || 0);
  if (fails >= 5) throw new Error('Too many attempts. Wait 5 minutes.');
  const now = Math.floor(Date.now() / 30000);
  const last = Number(props.getProperty('LAST_STEP') || 0);
  for (let step = now - 1; step <= now + 1; step++) {
    if (step > last && totp_(secret, step) === String(code)) {
      props.setProperty('LAST_STEP', String(step));
      cache.remove('fails');
      const token = Utilities.getUuid();
      cache.put('s:' + token, '1', 21600);
      return token;
    }
  }
  cache.put('fails', String(fails + 1), 300);
  throw new Error('Wrong or already used code.');
}

function session_(token) {
  if (!token || !CacheService.getScriptCache().get('s:' + token)) throw new Error('Session expired. Lock and sign in again.');
}

// Returns the setup key only while two-step is not yet confirmed.
function getSetup() {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const props = PropertiesService.getScriptProperties();
    const hasVault = book_().getSheetByName(META).getLastRow() > 1;
    if (props.getProperty('TOTP_SECRET')) return { enrolled: true, hasVault: hasVault };
    let secret = props.getProperty('TOTP_PENDING');
    if (!secret) {
      const bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, Utilities.getUuid() + Utilities.getUuid());
      secret = bytes.slice(0, 32).map(function (b) { return B32[b & 31]; }).join('');
      props.setProperty('TOTP_PENDING', secret);
    }
    return { enrolled: false, secret: secret, hasVault: hasVault };
  } finally { lock.releaseLock(); }
}

function login(code) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const props = PropertiesService.getScriptProperties();
    const saved = props.getProperty('TOTP_SECRET');
    const secret = saved || props.getProperty('TOTP_PENDING');
    if (!secret) throw new Error('Reload the page.');
    const token = check_(secret, code);
    if (!saved) { props.setProperty('TOTP_SECRET', secret); props.deleteProperty('TOTP_PENDING'); }
    return token;
  } finally { lock.releaseLock(); }
}

function logout(token) {
  if (token) CacheService.getScriptCache().remove('s:' + token);
}

function getVault(token) {
  session_(token);
  return locked_(function (ss) {
    const m = ss.getSheetByName(META).getDataRange().getValues()[1];
    const items = ss.getSheetByName(ITEMS).getDataRange().getValues().slice(1)
      .map(function (r) { return { id: r[0], iv: r[1], data: r[2] }; });
    return { meta: m ? { salt: m[0], iterations: Number(m[1]), checkIv: m[2], check: m[3] } : null, items: items };
  });
}

function initVault(token, meta) {
  session_(token);
  return locked_(function (ss) {
    const sh = ss.getSheetByName(META);
    if (sh.getLastRow() > 1) throw new Error('Vault already exists');
    sh.appendRow([cipher_(meta.salt), Number(meta.iterations), cipher_(meta.checkIv), cipher_(meta.check)]);
  });
}

function findRow_(sh, id) {
  const ids = sh.getDataRange().getValues().map(function (r) { return r[0]; });
  const i = ids.indexOf(id);
  return i < 1 ? 0 : i + 1;
}

// "due" (rotation date in ms) is the only readable field, so the daily reminder can use it.
function saveItem(token, item) {
  session_(token);
  if (!ID.test(item.id)) throw new Error('Invalid id');
  const due = Number(item.due) || '';
  const row = [item.id, cipher_(item.iv), cipher_(item.data), new Date().toISOString(), due, ''];
  return locked_(function (ss) {
    const sh = ss.getSheetByName(ITEMS);
    const n = findRow_(sh, item.id);
    if (!n) return void sh.appendRow(row);
    const old = sh.getRange(n, 5, 1, 2).getValues()[0];
    if (old[0] === due) row[5] = old[1];
    sh.getRange(n, 1, 1, row.length).setValues([row]);
  });
}

// Run once from the editor: grants permissions and schedules the reminder.
function setup() {
  const exists = ScriptApp.getProjectTriggers().some(function (t) { return t.getHandlerFunction() === 'dailyCheck'; });
  if (!exists) ScriptApp.newTrigger('dailyCheck').timeBased().everyDays(1).atHour(9).create();
}

// Emails a count only. Names stay encrypted, so the mail cannot list them.
function dailyCheck() {
  locked_(function (ss) {
    const sh = ss.getSheetByName(ITEMS);
    const rows = sh.getDataRange().getValues();
    const limit = Date.now() + WARN_MS;
    const pending = [];
    for (let i = 1; i < rows.length; i++) {
      const due = rows[i][4];
      if (due && due <= limit && rows[i][5] !== due) pending.push({ row: i + 1, due: due });
    }
    if (!pending.length) return;
    MailApp.sendEmail(Session.getEffectiveUser().getEmail(), 'Vault: time to rotate',
      pending.length + ' item(s) reach their rotation date within 7 days or are overdue.\n\n' +
      'Open Vault to see which: ' + ScriptApp.getService().getUrl());
    pending.forEach(function (p) { sh.getRange(p.row, 6).setValue(p.due); });
  });
}

function deleteItem(token, id) {
  session_(token);
  if (!ID.test(id)) throw new Error('Invalid id');
  return locked_(function (ss) {
    const sh = ss.getSheetByName(ITEMS);
    const n = findRow_(sh, id);
    if (n) sh.deleteRow(n);
  });
}
