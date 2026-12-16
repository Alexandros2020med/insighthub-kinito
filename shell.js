/* Insight Hub κινητό – «κέλυφος».
   Δεν περιέχει δεδομένα. Φορτώνει το κρυπτογραφημένο αρχείο από το Drive (με τον επιλογέα αρχείων του κινητού),
   το ξεκλειδώνει με τον κωδικό, το κρατά κρυπτογραφημένο στο κινητό, και κρατά τα σχόλια πεδίου μέχρι να σταλούν.
   Οι οθόνες των δεδομένων (renderer) έρχονται μέσα στο κρυπτογραφημένο αρχείο. */
(function () {
  "use strict";
  const SHELL_VERSION = "1.1.0";
  const RENDERER_API = 1;
  const ITER = 600000;
  const CFG = Object.assign({ appName: "Insight Hub", lockMinutes: 5, backgroundLockMinutes: 1, googleClientId: "",
    driveFolder: "Insight Hub κινητό", driveFile: "insighthub.ihm", driveComments: "σχόλια" }, window.IH_CONFIG || {});
  const DRIVE_ON = /\.apps\.googleusercontent\.com$/.test(String(CFG.googleClientId || "").trim());
  const $shell = document.getElementById("shell");
  const $app = document.getElementById("app");
  const enc = new TextEncoder(), dec = new TextDecoder();

  /* ---------------- αποθήκευση (IndexedDB) ---------------- */
  let dbp = null;
  function idb() {
    if (!dbp) dbp = new Promise((res, rej) => {
      const r = indexedDB.open("insighthub-kinito", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
    return dbp;
  }
  async function kvGet(k) { const d = await idb(); return new Promise((res, rej) => { const q = d.transaction("kv").objectStore("kv").get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); }
  async function kvSet(k, v) { const d = await idb(); return new Promise((res, rej) => { const t = d.transaction("kv", "readwrite"); t.objectStore("kv").put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); }
  async function kvClear() { const d = await idb(); return new Promise((res, rej) => { const t = d.transaction("kv", "readwrite"); t.objectStore("kv").clear(); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); }

  /* ---------------- κρυπτογράφηση (WebCrypto) ---------------- */
  const b64 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function derive(pw, salt, iter) {
    const base = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter || ITER }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function aesEnc(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj))));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function aesDec(key, box) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
    return JSON.parse(dec.decode(pt));
  }
  async function openFile(text, pw) {   // αρχείο από το laptop
    let env;
    try { env = JSON.parse(text); } catch (e) { throw new Error("Δεν είναι αρχείο του Insight Hub."); }
    if (env.format !== "IHM1" || env.kind !== "data") throw new Error("Δεν είναι αρχείο δεδομένων του Insight Hub (.ihm).");
    const key = await derive(pw, unb64(env.salt), env.iter);
    try { return await aesDec(key, env); } catch (e) { throw new Error("WRONG"); }
  }
  async function sealComments(obj, pw) { // αρχείο σχολίων προς το laptop – ίδια μορφή με το laptop
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await derive(pw, salt, ITER);
    const box = await aesEnc(key, obj);
    return JSON.stringify({ format: "IHM1", kind: "comments", kdf: "PBKDF2-SHA256", iter: ITER, cipher: "AES-256-GCM", salt: b64(salt), iv: box.iv, ct: box.ct });
  }

  /* ---------------- Google Drive (αυτόματος συγχρονισμός) ----------------
     Το κλειδί πρόσβασης (1 ώρα) μένει μόνο στη μνήμη και κρυπτογραφημένο στο κινητό. */
  const G = { token: null, exp: 0, client: null, waiters: null, folder: null, sub: null, last: "", err: "", busy: false };
  const FOLDER_MIME = "application/vnd.google-apps.folder";
  const gExpOk = () => { try { return Number(localStorage.getItem("ih_gexp") || 0) > Date.now() + 60000; } catch (e) { return false; } };
  function gLoad() {
    if (!DRIVE_ON || document.getElementById("gsi")) return;
    const sc = document.createElement("script"); sc.id = "gsi"; sc.src = "https://accounts.google.com/gsi/client"; sc.async = true;
    sc.onload = () => {
      try {
        G.client = google.accounts.oauth2.initTokenClient({
          client_id: CFG.googleClientId.trim(), scope: "https://www.googleapis.com/auth/drive",
          callback: (r) => gDone(r && r.access_token ? r : null, r && r.error),
          error_callback: (e) => gDone(null, (e && e.type) || "popup")
        });
      } catch (e) { G.err = e.message; }
    };
    document.head.appendChild(sc);
  }
  function gDone(r, err) {
    if (r) {
      G.token = r.access_token; G.exp = Date.now() + (Number(r.expires_in) || 3600) * 1000; G.err = "";
      try { localStorage.setItem("ih_gexp", String(G.exp)); localStorage.setItem("ih_gok", "1"); } catch (e) {}
      if (S.key) saveToken();
    } else G.err = err === "popup_closed" ? "Η σύνδεση με το Google ακυρώθηκε." : "Δεν έγινε σύνδεση με το Google (" + (err || "σφάλμα") + ").";
    const w = G.waiters; G.waiters = null; (w || []).forEach((f) => f(!!r));
  }
  // Πρέπει να καλείται ΑΜΕΣΑ μέσα στο πάτημα του χρήστη (πριν από οποιοδήποτε await).
  function gRequest() {
    if (G.token && G.exp > Date.now() + 60000) return Promise.resolve(true);
    if (!G.client) return Promise.resolve(false);
    const p = new Promise((res) => { (G.waiters = G.waiters || []).push(res); });
    if (G.waiters.length === 1) {
      let ok = false; try { ok = localStorage.getItem("ih_gok") === "1"; } catch (e) {}
      try { G.client.requestAccessToken({ prompt: ok ? "" : "consent" }); } catch (e) { gDone(null, e.message); }
    }
    return p;
  }
  async function saveToken() { if (G.token) await kvSet("gtok", await aesEnc(S.key, { t: G.token, e: G.exp })); }
  async function restoreToken() {
    if (!DRIVE_ON || (G.token && G.exp > Date.now() + 60000)) return;
    try { const b = await kvGet("gtok"); if (!b) return; const o = await aesDec(S.key, b); if (o.e > Date.now() + 60000) { G.token = o.t; G.exp = o.e; } } catch (e) {}
  }
  const gReady = () => DRIVE_ON && !!G.token && G.exp > Date.now() + 60000;
  async function gfetch(url, opt) {
    const o = Object.assign({}, opt || {}); o.headers = Object.assign({ Authorization: "Bearer " + G.token }, o.headers || {});
    const r = await fetch(url, o);
    if (r.status === 401) { G.token = null; G.exp = 0; try { localStorage.removeItem("ih_gexp"); } catch (e) {} throw new Error("AUTH"); }
    if (!r.ok) throw new Error("Google Drive: σφάλμα " + r.status);
    return r;
  }
  const qv = (s) => String(s).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  async function gList(q, fields) {
    const u = "https://www.googleapis.com/drive/v3/files?pageSize=10&orderBy=modifiedTime%20desc&q=" + encodeURIComponent(q) + "&fields=" + encodeURIComponent("files(" + (fields || "id,name") + ")");
    return (await (await gfetch(u)).json()).files || [];
  }
  async function gFolder() {
    if (G.folder) return G.folder;
    const f = await gList(`name='${qv(CFG.driveFolder)}' and mimeType='${FOLDER_MIME}' and 'root' in parents and trashed=false`);
    if (!f.length) throw new Error(`Δεν βρέθηκε ο φάκελος «${CFG.driveFolder}» στο Google Drive. Είναι σωστός ο λογαριασμός Google;`);
    return (G.folder = f[0].id);
  }
  async function gSub() {
    if (G.sub) return G.sub;
    const fid = await gFolder();
    const f = await gList(`name='${qv(CFG.driveComments)}' and mimeType='${FOLDER_MIME}' and '${fid}' in parents and trashed=false`);
    if (f.length) return (G.sub = f[0].id);
    const r = await gfetch("https://www.googleapis.com/drive/v3/files?fields=id", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: CFG.driveComments, mimeType: FOLDER_MIME, parents: [fid] }) });
    return (G.sub = (await r.json()).id);
  }
  async function gGetData() {   // επιστρέφει {text, mod} ή null αν δεν άλλαξε
    const fid = await gFolder();
    const f = await gList(`name='${qv(CFG.driveFile)}' and '${fid}' in parents and trashed=false`, "id,modifiedTime,size");
    if (!f.length) throw new Error(`Δεν βρέθηκε το αρχείο ${CFG.driveFile} στο Drive.`);
    const mod = f[0].modifiedTime + "|" + f[0].size;
    if (S.data && mod === (await kvGet("gmod"))) return null;
    const text = await (await gfetch("https://www.googleapis.com/drive/v3/files/" + f[0].id + "?alt=media")).text();
    return { text, mod };
  }
  async function gPut(name, raw) {
    const sub = await gSub(), b = "ih" + Math.random().toString(36).slice(2);
    const body = `--${b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify({ name, parents: [sub] })}\r\n--${b}\r\nContent-Type: application/octet-stream\r\n\r\n${raw}\r\n--${b}--`;
    await gfetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id", { method: "POST", headers: { "Content-Type": "multipart/related; boundary=" + b }, body });
  }
  const hhmm = () => new Date().toLocaleTimeString("el-GR", { hour: "2-digit", minute: "2-digit", hour12: false });
  let renderPending = false;
  // Συγχρονισμός: φέρνει νέα δεδομένα αν άλλαξαν και στέλνει τα σχόλια που δεν έχουν σταλεί.
  async function driveSync(quiet) {
    if (!DRIVE_ON) return { off: true };
    if (!gReady()) return { needAuth: true };
    if (G.busy) return { busy: true };
    G.busy = true; G.err = "";
    const out = { updated: false, sent: 0 };
    try {
      if (S.comments.some((c) => !c.sentAt)) out.sent = (await uploadUnsent()).count;
      const got = await gGetData();
      if (got) {
        let data;
        try { data = await loadFile(got.text, S.pw, false, true); }
        catch (e) {
          if (e.message !== "WRONG" || quiet) throw e.message === "WRONG" ? new Error("Ο κωδικός άλλαξε στο laptop. Πατήστε «Ενημέρωση» για να βάλετε τον νέο.") : e;
          const np = window.prompt("Το αρχείο έχει νέο κωδικό. Γράψτε τον νέο κωδικό:");
          if (!np) throw new Error("Η ενημέρωση ακυρώθηκε.");
          try { data = await loadFile(got.text, np, false, true); } catch (e2) { throw new Error(e2.message === "WRONG" ? "Λάθος κωδικός." : e2.message); }
        }
        await kvSet("gmod", got.mod); out.updated = true; out.data = data;
      }
      G.last = hhmm();
    } catch (e) {
      G.err = e.message === "AUTH" ? "Η σύνδεση με το Google έληξε. Πατήστε «Ενημέρωση»." : e.message === "Failed to fetch" ? "Χωρίς internet – δείχνει τα τελευταία δεδομένα." : e.message;
      out.error = G.err;
    } finally { G.busy = false; }
    if (out.updated) { if (/^#\/new/.test(location.hash)) renderPending = true; else renderApp(); }
    return out;
  }
  window.addEventListener("hashchange", () => { if (renderPending && S.key && !/^#\/new/.test(location.hash)) { renderPending = false; renderApp(); } });
  async function uploadUnsent() {
    const list = S.comments.filter((c) => !c.sentAt);
    if (!list.length) return { count: 0 };
    const raw = await sealComments({ app: "insighthub", kind: "comments", created: new Date().toISOString(), comments: list }, S.pw);
    const name = commentFileName();
    await gPut(name, raw);
    const t = new Date().toISOString(), ids = new Set(list.map((c) => c.id));
    S.comments.forEach((c) => { if (ids.has(c.id)) c.sentAt = t; });
    await saveComments();
    G.err = ""; G.last = hhmm();
    return { count: list.length, name };
  }
  function commentFileName() {
    const d = new Date(), p = (n) => String(n).padStart(2, "0");
    return `IH_sxolia_${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}.ihc`;
  }

  /* ---------------- κατάσταση ---------------- */
  let S = { pw: null, key: null, data: null, comments: [] };
  let idleTimer = null, hiddenAt = 0;

  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const LOCK_ICON = '<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#17171a" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h2M13 7h2M9 11h2M13 11h2M10 21v-4h4v4"/></svg>';

  function fails() { try { return JSON.parse(localStorage.getItem("ih_fails") || '{"n":0,"until":0}'); } catch (e) { return { n: 0, until: 0 }; } }
  function setFails(f) { try { localStorage.setItem("ih_fails", JSON.stringify(f)); } catch (e) {} }

  function showShell(html) { $app.hidden = true; $app.innerHTML = ""; $shell.hidden = false; $shell.innerHTML = html; }

  /* ---------------- οθόνες κελύφους ---------------- */
  async function start() {
    const dsalt = await kvGet("dsalt");
    const data = await kvGet("data");
    if (!dsalt || !data) return firstRun();
    lockScreen();
  }

  function firstRun(msg) {
    showShell(`<main class="sh-dark">
      <div class="sh-top"><div class="sh-logo">${LOCK_ICON}</div><h1>${esc(CFG.appName)}</h1>
      <p>${DRIVE_ON ? "Πρώτη ρύθμιση. Βάλτε τον κωδικό και συνδεθείτε με τον λογαριασμό Google όπου είναι ο φάκελος «" + esc(CFG.driveFolder) + "»." : "Πρώτη ρύθμιση. Φορτώστε το αρχείο <b>insighthub.ihm</b> από τον φάκελο «Insight Hub κινητό» του Google Drive."}</p></div>
      <form class="sh-form" id="f1">
        <label>Κωδικός<input type="password" id="pw" autocomplete="current-password" required></label>
        ${DRIVE_ON ? '<button class="sh-btn" type="submit" id="gdrive">Σύνδεση με Google Drive</button><p class="sh-small">ή χειροκίνητα από αρχείο:</p>' : ""}
        <label class="sh-file"><input type="file" id="file" accept=".ihm,application/octet-stream,application/json,*/*"><span id="fname">Επιλογή αρχείου…</span></label>
        ${DRIVE_ON ? "" : '<button class="sh-btn" type="submit">Φόρτωση & ξεκλείδωμα</button>'}
        <p class="sh-msg" id="msg">${esc(msg || "")}</p>
        <p class="sh-small">Εφαρμογή ${SHELL_VERSION} · τα δεδομένα μένουν κρυπτογραφημένα στο κινητό.</p>
      </form></main>`);
    const file = document.getElementById("file");
    const f1 = document.getElementById("f1");
    file.onchange = () => {
      document.getElementById("fname").textContent = file.files[0] ? file.files[0].name : "Επιλογή αρχείου…";
      if (DRIVE_ON && file.files[0]) f1.requestSubmit ? f1.requestSubmit() : f1.dispatchEvent(new Event("submit"));
    };
    f1.onsubmit = async (e) => {
      e.preventDefault();
      const m = document.getElementById("msg"), pw = document.getElementById("pw").value;
      if (!pw) { m.textContent = "Γράψτε πρώτα τον κωδικό."; return; }
      if (file.files[0]) {
        m.textContent = "Ξεκλείδωμα…";
        try { await loadFile(await file.files[0].text(), pw, true); }
        catch (err) { m.textContent = err.message === "WRONG" ? "Λάθος κωδικός." : err.message; }
        return;
      }
      if (!DRIVE_ON) { m.textContent = "Διαλέξτε πρώτα το αρχείο."; return; }
      const auth = gRequest();             // μέσα στο πάτημα – ανοίγει το παράθυρο της Google
      m.textContent = "Σύνδεση με το Google…";
      if (!(await auth)) { m.textContent = G.err || (G.client ? "Δεν έγινε σύνδεση." : "Χωρίς σύνδεση με το Google. Ελέγξτε το internet."); return; }
      try {
        m.textContent = "Λήψη από το Drive…";
        const got = await gGetData();
        m.textContent = "Ξεκλείδωμα…";
        await loadFile(got.text, pw, true);
        await kvSet("gmod", got.mod); await saveToken(); G.last = hhmm(); refreshStatus();
      } catch (err) { m.textContent = err.message === "WRONG" ? "Λάθος κωδικός." : err.message === "AUTH" ? "Η σύνδεση με το Google έληξε. Δοκιμάστε ξανά." : err.message; }
    };
  }

  function lockScreen(msg) {
    S = { pw: null, key: null, data: null, comments: [] };
    G.token = null; G.exp = 0; renderPending = false;
    clearTimeout(idleTimer);
    showShell(`<main class="sh-dark">
      <div class="sh-top"><div class="sh-logo">${LOCK_ICON}</div><h1>${esc(CFG.appName)}</h1>
      <p>Τα δεδομένα στο κινητό είναι κρυπτογραφημένα. Βάλτε τον κωδικό για να τα δείτε.</p></div>
      <form class="sh-form" id="f2">
        <label>Κωδικός<input type="password" id="pw" autocomplete="current-password" required autofocus></label>
        <button class="sh-btn" type="submit" id="go">Ξεκλείδωμα</button>
        <p class="sh-msg" id="msg">${esc(msg || "")}</p>
        <p class="sh-small" id="info"></p>
        <p class="sh-small">Κλειδώνει μόνο του μετά από ${CFG.lockMinutes} λεπτά χωρίς χρήση.<br>5 λάθος κωδικοί → αναμονή 30 δευτερολέπτων.</p>
      </form></main>`);
    kvGet("built").then((b) => { if (b) document.getElementById("info").textContent = "Δεδομένα της " + b; });
    document.getElementById("f2").onsubmit = async (e) => {
      e.preventDefault();
      const m = document.getElementById("msg");
      const f = fails();
      if (f.until > Date.now()) { m.textContent = `Περιμένετε ${Math.ceil((f.until - Date.now()) / 1000)} δευτερόλεπτα.`; return; }
      const auth = DRIVE_ON && !gExpOk() && navigator.onLine && G.client ? gRequest() : null;  // μέσα στο πάτημα
      m.textContent = "Ξεκλείδωμα…";
      document.getElementById("go").disabled = true;
      try {
        await unlock(document.getElementById("pw").value);
        if (DRIVE_ON) (auth || Promise.resolve(true)).then(async (ok) => { if (ok && S.key) { if (G.token) await saveToken(); await restoreToken(); driveSync(true).then(refreshStatus); } });
      }
      catch (err) {
        document.getElementById("go").disabled = false;
        if (err.message === "WRONG") {
          const n = f.n + 1;
          setFails(n >= 5 ? { n: 0, until: Date.now() + 30000 } : { n, until: 0 });
          m.textContent = n >= 5 ? "5 λάθος κωδικοί. Περιμένετε 30 δευτερόλεπτα." : `Λάθος κωδικός (${n}/5).`;
        } else m.textContent = err.message;
      }
    };
  }

  /* ---------------- ξεκλείδωμα / φόρτωση ---------------- */
  async function deviceKey(pw) {
    let dsalt = await kvGet("dsalt");
    if (!dsalt) { dsalt = b64(crypto.getRandomValues(new Uint8Array(16))); await kvSet("dsalt", dsalt); }
    return derive(pw, unb64(dsalt), ITER);
  }
  async function unlock(pw) {
    const key = await deviceKey(pw);
    let data;
    try { data = await aesDec(key, await kvGet("data")); } catch (e) { throw new Error("WRONG"); }
    const cbox = await kvGet("comments");
    const comments = cbox ? await aesDec(key, cbox) : [];
    setFails({ n: 0, until: 0 });
    S = { pw, key, data, comments };
    await restoreToken();
    await pruneImported();
    renderApp();
  }
  async function loadFile(text, pw, first, noRender) {
    const data = await openFile(text, pw);
    if (data.app !== "insighthub") throw new Error("Δεν είναι αρχείο του Insight Hub.");
    if ((data.rendererApi || 0) > RENDERER_API) throw new Error("Χρειάζεται ενημέρωση εφαρμογής: κλείστε και ανοίξτε ξανά την εφαρμογή με σύνδεση στο internet.");
    if (first) { await kvClear(); }
    const rekey = !first && pw !== S.pw;          // νέος κωδικός από το laptop
    if (rekey) await kvSet("dsalt", b64(crypto.getRandomValues(new Uint8Array(16))));
    const key = first || rekey ? await deviceKey(pw) : S.key;
    const comments = first ? [] : S.comments;
    await kvSet("data", await aesEnc(key, data));
    await kvSet("built", data.built || "");
    setFails({ n: 0, until: 0 });
    S = { pw, key, data, comments };
    if (rekey) { await saveComments(); if (G.token) await saveToken(); }
    await pruneImported();
    if (!noRender) renderApp();
    return data;
  }
  async function saveComments() { await kvSet("comments", await aesEnc(S.key, S.comments)); }
  async function pruneImported() {
    const done = new Set((S.data && S.data.imported) || []);
    const before = S.comments.length;
    S.comments = S.comments.filter((c) => !done.has(c.id));
    if (S.comments.length !== before) await saveComments();
  }

  /* ---------------- σχόλια ---------------- */
  const uid = () => { const a = crypto.getRandomValues(new Uint8Array(8)); return Date.now().toString(36) + "-" + Array.from(a, (x) => x.toString(16).padStart(2, "0")).join(""); };
  const api = {
    get data() { return S.data; },
    get comments() { return S.comments.slice(); },
    shellVersion: SHELL_VERSION,
    get drive() { return DRIVE_ON ? { enabled: true, connected: gReady(), last: G.last, error: G.err, busy: G.busy } : { enabled: false }; },
    // Πατήθηκε «Ενημέρωση»: σύνδεση (αν χρειάζεται) μέσα στο πάτημα, μετά συγχρονισμός.
    sync() {
      if (!DRIVE_ON) return Promise.resolve({ off: true });
      const auth = gRequest();
      return auth.then((ok) => ok ? driveSync(false) : { error: G.err || "Δεν έγινε σύνδεση με το Google." });
    },
    async addComment(c) {
      const item = { id: uid(), created: new Date().toISOString(), text: String(c.text || "").trim(), tag: c.tag || "",
        propertyIds: (c.propertyIds || []).map(Number).filter(Boolean), clientId: c.clientId ? Number(c.clientId) : null, sentAt: null };
      if (!item.text) throw new Error("Γράψτε κάτι στο σχόλιο.");
      S.comments.push(item); await saveComments();
      if (gReady() && navigator.onLine) uploadUnsent().then(refreshStatus).catch((e) => { G.err = e.message === "AUTH" ? "Η σύνδεση με το Google έληξε." : e.message; });
      return item;
    },
    async deleteComment(id) { S.comments = S.comments.filter((c) => c.id !== id); await saveComments(); },
    async sendComments() {
      if (DRIVE_ON) {
        if (!S.comments.some((c) => !c.sentAt)) throw new Error("Όλα τα σχόλια έχουν ήδη σταλεί.");
        const auth = gRequest();
        if (await auth) {
          try { const r = await uploadUnsent(); return { name: r.name, how: "drive", count: r.count }; }
          catch (e) { if (e.message === "AUTH") throw new Error("Η σύνδεση με το Google έληξε. Πατήστε ξανά."); if (e.message !== "Failed to fetch") throw e; }
        }
        // χωρίς σύνδεση: συνεχίζει με κοινοποίηση αρχείου όπως πριν
      }
      const list = S.comments.slice();
      if (!list.length) throw new Error("Δεν υπάρχουν σχόλια για αποστολή.");
      const raw = await sealComments({ app: "insighthub", kind: "comments", created: new Date().toISOString(), comments: list }, S.pw);
      const name = commentFileName();
      const file = new File([raw], name, { type: "application/octet-stream" });
      let how = "share";
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        try { await navigator.share({ files: [file], title: "Σχόλια Insight Hub" }); }
        catch (e) { if (e && e.name === "AbortError") return { cancelled: true }; how = "download"; }
      } else how = "download";
      if (how === "download") {
        const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = name; document.body.appendChild(a); a.click();
        setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
      }
      const t = new Date().toISOString();
      S.comments.forEach((c) => { if (!c.sentAt) c.sentAt = t; });
      await saveComments();
      return { name, how, count: list.length };
    },
    async shareText(text) {
      if (navigator.share) { try { await navigator.share({ title: "Insight Hub", text }); return true; } catch (e) { return false; } }
      try { await navigator.clipboard.writeText(text); return "copied"; } catch (e) { return false; }
    },
    pickUpdate() {
      return new Promise((resolve, reject) => {
        const inp = document.createElement("input"); inp.type = "file"; inp.accept = ".ihm,application/octet-stream,application/json,*/*";
        inp.onchange = async () => {
          if (!inp.files[0]) return resolve(null);
          const text = await inp.files[0].text();
          try { resolve(await loadFile(text, S.pw, false)); }
          catch (e) {
            if (e.message !== "WRONG") return reject(e);
            const np = window.prompt("Το αρχείο έχει νέο κωδικό. Γράψτε τον νέο κωδικό:");
            if (!np) return resolve(null);
            try { resolve(await loadFile(text, np, false)); }
            catch (e2) { reject(new Error(e2.message === "WRONG" ? "Λάθος κωδικός." : e2.message)); }
          }
        };
        inp.click();
      });
    },
    lock() { lockScreen(); },
    async wipe() { await kvClear(); try { ["ih_fails", "ih_gexp", "ih_gok"].forEach((k) => localStorage.removeItem(k)); } catch (e) {} G.token = null; G.exp = 0; S = { pw: null, key: null, data: null, comments: [] }; firstRun("Τα δεδομένα διαγράφηκαν από το κινητό."); },
    esc
  };

  function refreshStatus() { try { window.dispatchEvent(new CustomEvent("ih-drive")); } catch (e) {} }

  /* ---------------- renderer ---------------- */
  function renderApp() {
    $shell.hidden = true; $shell.innerHTML = ""; $app.hidden = false;
    const r = S.data.renderer || {};
    let st = document.getElementById("ih-renderer-css");
    if (!st) { st = document.createElement("style"); st.id = "ih-renderer-css"; document.head.appendChild(st); }
    st.textContent = r.css || "";
    try {
      // eslint-disable-next-line no-new-func
      new Function("IH", "root", r.js || "root.textContent='Λείπει η προβολή.'")(api, $app);
    } catch (e) {
      $app.innerHTML = `<p style="padding:24px">Σφάλμα προβολής: ${esc(e.message)}</p>`;
    }
    armIdle();
  }

  /* ---------------- αυτόματο κλείδωμα ---------------- */
  function armIdle() {
    clearTimeout(idleTimer);
    if (!S.key) return;
    idleTimer = setTimeout(() => lockScreen("Κλείδωσε λόγω αδράνειας."), CFG.lockMinutes * 60000);
  }
  ["pointerdown", "keydown", "scroll", "touchstart"].forEach((ev) => document.addEventListener(ev, () => { if (S.key) armIdle(); }, { passive: true, capture: true }));
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) hiddenAt = Date.now();
    else if (S.key && hiddenAt && Date.now() - hiddenAt > CFG.backgroundLockMinutes * 60000) lockScreen();
  });

  gLoad();
  if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("sw.js").catch(() => {});
  start().catch((e) => showShell(`<main class="sh-dark"><p class="sh-msg">Σφάλμα: ${esc(e.message)}</p></main>`));
})();
