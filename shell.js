/* Insight Hub κινητό – «κέλυφος».
   Δεν περιέχει δεδομένα. Φορτώνει το κρυπτογραφημένο αρχείο από το Drive (με τον επιλογέα αρχείων του κινητού),
   το ξεκλειδώνει με τον κωδικό, το κρατά κρυπτογραφημένο στο κινητό, και κρατά τα σχόλια πεδίου μέχρι να σταλούν.
   Οι οθόνες των δεδομένων (renderer) έρχονται μέσα στο κρυπτογραφημένο αρχείο. */
(function () {
  "use strict";
  const SHELL_VERSION = "1.0.0";
  const RENDERER_API = 1;
  const ITER = 600000;
  const CFG = Object.assign({ appName: "Insight Hub", lockMinutes: 5, backgroundLockMinutes: 1 }, window.IH_CONFIG || {});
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
      <p>Πρώτη ρύθμιση. Φορτώστε το αρχείο <b>insighthub.ihm</b> από τον φάκελο «Insight Hub κινητό» του Google Drive.</p></div>
      <form class="sh-form" id="f1">
        <label class="sh-file"><input type="file" id="file" accept=".ihm,application/octet-stream,application/json,*/*"><span id="fname">Επιλογή αρχείου…</span></label>
        <label>Κωδικός<input type="password" id="pw" autocomplete="current-password" required></label>
        <button class="sh-btn" type="submit">Φόρτωση & ξεκλείδωμα</button>
        <p class="sh-msg" id="msg">${esc(msg || "")}</p>
        <p class="sh-small">Εφαρμογή ${SHELL_VERSION} · τα δεδομένα μένουν κρυπτογραφημένα στο κινητό.</p>
      </form></main>`);
    const file = document.getElementById("file");
    file.onchange = () => { document.getElementById("fname").textContent = file.files[0] ? file.files[0].name : "Επιλογή αρχείου…"; };
    document.getElementById("f1").onsubmit = async (e) => {
      e.preventDefault();
      const m = document.getElementById("msg");
      if (!file.files[0]) { m.textContent = "Διαλέξτε πρώτα το αρχείο."; return; }
      m.textContent = "Ξεκλείδωμα…";
      try {
        await loadFile(await file.files[0].text(), document.getElementById("pw").value, true);
      } catch (err) { m.textContent = err.message === "WRONG" ? "Λάθος κωδικός." : err.message; }
    };
  }

  function lockScreen(msg) {
    S = { pw: null, key: null, data: null, comments: [] };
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
      m.textContent = "Ξεκλείδωμα…";
      document.getElementById("go").disabled = true;
      try { await unlock(document.getElementById("pw").value); }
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
    await pruneImported();
    renderApp();
  }
  async function loadFile(text, pw, first) {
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
    if (rekey) await saveComments();
    await pruneImported();
    renderApp();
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
    async addComment(c) {
      const item = { id: uid(), created: new Date().toISOString(), text: String(c.text || "").trim(), tag: c.tag || "",
        propertyIds: (c.propertyIds || []).map(Number).filter(Boolean), clientId: c.clientId ? Number(c.clientId) : null, sentAt: null };
      if (!item.text) throw new Error("Γράψτε κάτι στο σχόλιο.");
      S.comments.push(item); await saveComments(); return item;
    },
    async deleteComment(id) { S.comments = S.comments.filter((c) => c.id !== id); await saveComments(); },
    async sendComments() {
      const list = S.comments.slice();
      if (!list.length) throw new Error("Δεν υπάρχουν σχόλια για αποστολή.");
      const raw = await sealComments({ app: "insighthub", kind: "comments", created: new Date().toISOString(), comments: list }, S.pw);
      const d = new Date(), p = (n) => String(n).padStart(2, "0");
      const name = `IH_sxolia_${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}.ihc`;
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
    async wipe() { await kvClear(); try { localStorage.removeItem("ih_fails"); } catch (e) {} S = { pw: null, key: null, data: null, comments: [] }; firstRun("Τα δεδομένα διαγράφηκαν από το κινητό."); },
    esc
  };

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

  if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("sw.js").catch(() => {});
  start().catch((e) => showShell(`<main class="sh-dark"><p class="sh-msg">Σφάλμα: ${esc(e.message)}</p></main>`));
})();
