/* museio: browser-side crypto + UI for the ccorch private Muse relay. Vanilla JS, no external scripts.
   The crypto functions also run under Node 20+ (globalThis.crypto.subtle); see tests/test_muse_private.py. */
"use strict";

const MUSEIO = (function () {
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const PREFIX = "MP1.";
  const CHUNK = 30000;
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  function b64uEnc(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function b64uDec(text) {
    if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("bad base64url");
    const s = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function hex(bytes) { return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""); }
  async function sha256(bytes) { return new Uint8Array(await subtle.digest("SHA-256", bytes)); }

  function b32(bytes) {
    let bits = 0, value = 0, out = "";
    for (const byte of bytes) {
      value = (value << 8) | byte; bits += 8;
      while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
      value &= (1 << bits) - 1;
    }
    if (bits > 0) out += B32[(value << (5 - bits)) & 31];
    return out;
  }
  function unb32(text) {
    let bits = 0, value = 0; const out = [];
    for (const ch of text) {
      const v = B32.indexOf(ch);
      if (v < 0) throw new Error("bad base32");
      value = (value << 5) | v; bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
      value &= (1 << bits) - 1;
    }
    return new Uint8Array(out);
  }

  async function keyCode(key) {
    const raw = b32(key) + b32((await sha256(key)).subarray(0, 3)).slice(0, 4);
    return raw.match(/.{1,4}/g).join("-");
  }
  async function parseKeyCode(text) {
    const raw = String(text).replace(/[\s-]/g, "").toUpperCase();
    if (!/^[A-Z2-7]{56}$/.test(raw)) throw new Error("鍵コードの形式が違います（英大文字と数字2〜7で56文字）");
    const key = unb32(raw.slice(0, 52));
    if (key.length !== 32 || b32(key) !== raw.slice(0, 52)) throw new Error("鍵コードの形式が違います");
    const check = b32((await sha256(key)).subarray(0, 3)).slice(0, 4);
    if (check !== raw.slice(52)) throw new Error("鍵コードのチェック文字が合いません（写し間違いの可能性）");
    return key;
  }
  async function keyKid(key) { return hex(await sha256(key)).slice(0, 16); }
  async function pointKid(point) { return hex(await sha256(point)).slice(0, 16); }
  function randomKey() { return globalThis.crypto.getRandomValues(new Uint8Array(32)); }

  const hasCompression = () => typeof CompressionStream !== "undefined" && typeof DecompressionStream !== "undefined";
  async function pipe(bytes, stream) {
    const out = new Response(new Blob([bytes]).stream().pipeThrough(stream));
    return new Uint8Array(await out.arrayBuffer());
  }
  const deflate = (bytes) => pipe(bytes, new CompressionStream("deflate-raw"));
  const inflate = (bytes) => pipe(bytes, new DecompressionStream("deflate-raw"));

  const aad = (job, token, t) => enc.encode(job + "|" + token + "|" + t);

  async function seal(keyBytes, text, job, token, t, compress) {
    const useZ = compress !== false && hasCompression();
    let body = enc.encode(text);
    if (useZ) body = await deflate(body);
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(job, token, t) }, key, body));
    return { iv: b64uEnc(iv), z: useZ ? "deflate-raw" : null, ct: b64uEnc(ct) };
  }
  async function open(keyBytes, obj, job, token, t) {
    const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    let body;
    try {
      body = new Uint8Array(await subtle.decrypt(
        { name: "AES-GCM", iv: b64uDec(obj.iv), additionalData: aad(job, token, t) }, key, b64uDec(obj.ct)));
    } catch (e) { throw new Error("復号できません（依頼と鍵が合っていません）"); }
    if (obj.z === "deflate-raw") {
      if (typeof DecompressionStream === "undefined") {
        const e = new Error("このブラウザは展開に未対応です（鍵の問題ではありません）"); e.noDecompress = true; throw e;
      }
      body = await inflate(body);
    }
    else if (obj.z !== null && obj.z !== undefined) throw new Error("未対応の圧縮形式です");
    return dec.decode(body);
  }
  const pack = (obj) => PREFIX + b64uEnc(enc.encode(JSON.stringify(obj)));
  function unpack(envelope, t) {
    const text = String(envelope).replace(/\s+/g, "");
    if (!text.startsWith(PREFIX)) throw new Error("暗号文の形式が違います");
    const obj = JSON.parse(dec.decode(b64uDec(text.slice(PREFIX.length))));
    if (!obj || obj.v !== 1 || obj.t !== t) throw new Error("暗号文の形式が違います");
    return obj;
  }

  /* answer envelope to ccorch's ECDH P-256 public key (JWK with x, y) */
  async function encryptAnswer(publicJwk, text, job, token, compress) {
    const point = new Uint8Array(65);
    point[0] = 4; point.set(b64uDec(publicJwk.x), 1); point.set(b64uDec(publicJwk.y), 33);
    const peer = await subtle.importKey("raw", point, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const shared = await subtle.deriveBits({ name: "ECDH", public: peer }, eph.privateKey, 256);
    const hk = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    const keyBytes = new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("museio v1 answer") }, hk, 256));
    const epk = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
    const sealed = await seal(keyBytes, text, job, token, "a", compress);
    return pack({ v: 1, t: "a", alg: "ECDH-P256-HKDF-SHA256-A256GCM", kid: await pointKid(point), epk: b64uEnc(epk),
                  iv: sealed.iv, z: sealed.z, ct: sealed.ct });
  }
  /* brief envelope (made by ccorch) decrypted with the brief key */
  async function decryptBrief(envelope, keyBytes, job, token) {
    const obj = unpack(envelope, "b");
    if (obj.alg !== "A256GCM" || obj.kid !== (await keyKid(keyBytes))) {
      const e = new Error("鍵が合いません（この依頼は別の鍵で暗号化されています）"); e.kidMismatch = true; throw e;
    }
    return open(keyBytes, obj, job, token, "b");
  }
  async function encryptBrief(keyBytes, text, job, token, compress) {
    const s = await seal(keyBytes, text, job, token, "b", compress);
    return pack({ v: 1, t: "b", alg: "A256GCM", kid: await keyKid(keyBytes), iv: s.iv, z: s.z, ct: s.ct });
  }

  function chunks(text) {
    const out = [];
    for (let i = 0; i < text.length; i += CHUNK) out.push(text.slice(i, i + CHUNK));
    return out.length ? out : [""];
  }
  function pageNodes(job, token, i, n, chunk) {
    return [{ tag: "p", children: ["job_id: " + job] }, { tag: "p", children: ["token: " + token] },
            { tag: "p", children: ["part: " + i + "/" + n] }, { tag: "p", children: ["---"] },
            { tag: "p", children: [chunk] }];
  }
  async function post(api, method, fields, fetchFn) {
    const res = await fetchFn(api + "/" + method, { method: "POST", body: new URLSearchParams(fields) });
    const text = await res.text();
    let value;
    try { value = JSON.parse(text); } catch (e) { throw new Error("Telegraph: " + text.slice(0, 300)); }
    if (!value.ok) throw new Error("Telegraph: " + String(value.error || text.slice(0, 300)));
    return value.result;
  }
  /* form-encoded POST (no custom headers => no CORS preflight); returns the page URLs */
  /* state = { urls: [...] } holds the pages already published; a retry with the same envelope and state resumes at the
     first unpublished part (onProgress(state) is called after every page so the caller can persist it). */
  async function publishEnvelope(api, job, token, envelope, fetchFn, state, onProgress) {
    fetchFn = fetchFn || globalThis.fetch.bind(globalThis);
    state = state || { urls: [] };
    const parts = chunks(envelope);
    let account = null;
    for (let i = state.urls.length + 1; i <= parts.length; i++) {
      if (!account) account = await post(api, "createAccount", { short_name: "museio" }, fetchFn);
      const page = await post(api, "createPage", {
        access_token: account.access_token, title: job + "-" + token + (i > 1 ? "-p" + i : ""),
        content: JSON.stringify(pageNodes(job, token, i, parts.length, parts[i - 1])), return_content: "false" }, fetchFn);
      state.urls.push(page.url);
      if (onProgress) onProgress(state);
    }
    return state.urls;
  }

  /* ---- publish cache: an envelope is resumed only when it was made from exactly the same plaintext ---- */
  const ENV_PREFIX = "museio_env_";
  async function cachedEnvelope(storage, envKey, plain, makeEnvelope) {
    const h = hex(await sha256(enc.encode(plain)));
    try {
      const v = JSON.parse(storage.getItem(envKey) || "null");
      if (v && v.h === h && typeof v.env === "string" && Array.isArray(v.urls)) return v;
    } catch (e) { /* unreadable cache: start again */ }
    const state = { env: await makeEnvelope(), urls: [], h };
    storage.setItem(envKey, JSON.stringify(state));
    return state;
  }
  function clearEnvelopeCache(storage) {
    const names = [];
    for (let i = 0; i < storage.length; i++) { const n = storage.key(i); if (n && n.startsWith(ENV_PREFIX)) names.push(n); }
    for (const n of names) storage.removeItem(n);
  }

  /* ---- brief keys: map kid -> key, the newest is "current"; an older typed key never replaces a newer one ---- */
  const KEYS_NAME = "museio_brief_keys", OLD_KEY_NAME = "museio_brief_key";
  function loadKeys(storage) {
    let value = null;
    try { value = JSON.parse(storage.getItem(KEYS_NAME) || "null"); } catch (e) { value = null; }
    if (!value || typeof value.keys !== "object" || value.keys === null) value = { keys: {}, current: null };
    try {
      const old = JSON.parse(storage.getItem(OLD_KEY_NAME) || "null");  // migrate the single-key entry
      if (old && old.kid && old.key) {
        if (!value.keys[old.kid]) value.keys[old.kid] = old.key;
        if (!value.current) value.current = old.kid;
        storage.setItem(KEYS_NAME, JSON.stringify(value));
        storage.removeItem(OLD_KEY_NAME);
      }
    } catch (e) { /* ignore */ }
    return value;
  }
  async function addKey(storage, keyBytes, makeCurrent) {
    const value = loadKeys(storage);
    const kid = await keyKid(keyBytes);
    value.keys[kid] = b64uEnc(keyBytes);
    if (makeCurrent || !value.current || !value.keys[value.current]) value.current = kid;
    storage.setItem(KEYS_NAME, JSON.stringify(value));
    return kid;
  }
  function currentKey(storage) {
    const v = loadKeys(storage);
    return v.current && v.keys[v.current] ? b64uDec(v.keys[v.current]) : null;
  }
  function keyForKid(storage, kid) {
    const v = loadKeys(storage);
    return kid && v.keys[kid] ? b64uDec(v.keys[kid]) : null;
  }
  function briefKid(envelope) { try { return unpack(envelope, "b").kid || null; } catch (e) { return null; } }

  return { cachedEnvelope, clearEnvelopeCache, loadKeys, addKey, currentKey, keyForKid, briefKid, b64uEnc, b64uDec, b32, unb32, keyCode, parseKeyCode, keyKid, pointKid, randomKey, hasCompression,
           encryptAnswer, decryptBrief, encryptBrief, chunks, pageNodes, publishEnvelope, sha256, hex };
})();

/* ---------------- UI (browser only) ---------------- */
(function () {
  if (typeof document === "undefined") return;
  const M = MUSEIO;
  const CFG = window.MUSEIO_CONFIG;
  const q = new URLSearchParams(location.search);
  // Short links (?j=MJ-… job, ?s=MJ-… setup) carry only the job number: Muse's safety layer masks token=/key-like URL
  // parameters, so the token and the gist id are resolved here (board file) instead of travelling in the URL.
  // The long form (?mode=…&job=…&token=…&g=…) still works for old board entries.
  const shortId = q.get("s") || q.get("j") || "";
  const mode = shortId ? (q.get("s") ? "setup" : "job") : q.get("mode");
  const job = shortId || q.get("job") || "";
  let token = q.get("token") || "", gist = q.get("g") || "";
  const $ = (id) => document.getElementById(id);
  const doneKey = "museio_done_" + job, envKey = "museio_env_" + job;
  const BUTTONS = ["publish", "noKey", "answer", "publishSetup", "makeKey", "remakeKey", "useKey"];
  let inFlight = false;
  const say = (id, text) => { $(id).textContent = text; };
  const show = (id, on) => { $(id).hidden = !on; };

  const storedKey = async () => M.currentKey(localStorage);
  const saveKey = (bytes, makeCurrent) => M.addKey(localStorage, bytes, makeCurrent);
  function doneUrls() {
    try { return JSON.parse(localStorage.getItem(doneKey) || "null"); } catch (e) { return null; }
  }
  async function resolveFromBoard() {
    if (token && gist) return;
    const id = gist || (CFG && CFG.gistId) || "";
    if (!id || !/^MJ-[0-9a-f]{6}$/.test(job)) return;
    const file = (CFG && CFG.gistFile) || "muse_jobs.md";
    let board = "";
    try {
      const r = await fetch("https://gist.githubusercontent.com/" + encodeURIComponent(CFG.gistOwner) + "/" + encodeURIComponent(id) +
        "/raw/" + encodeURIComponent(file) + "?t=" + Date.now(), { cache: "no-store" });
      if (r.ok) board = await r.text();
    } catch (e) { /* fall through to the API */ }
    if (!board) {
      const r = await fetch("https://api.github.com/gists/" + encodeURIComponent(id));
      if (r.ok) { const f = (await r.json()).files[file]; board = f ? f.content : ""; }
    }
    const at = board.split(/\r?\n## /).find((part) => part === job || part.startsWith(job + "\n") || part.startsWith(job + "\r\n"));
    const m = at && at.match(/^token: ([0-9a-f]{16})\s*$/m);
    if (m) { token = token || m[1]; gist = gist || id; }
  }
  function checkParams() {
    if (!CFG) { say("status", "このページは設定されていません。"); return false; }
    if (!/^MJ-[0-9a-f]{6}$/.test(job) || !/^[0-9a-f]{16}$/.test(token)) {
      say("status", "依頼の情報（job / token）が正しくありません。リンクを開き直してください。"); return false;
    }
    return true;
  }
  function setButtons(disabled) { for (const id of BUTTONS) if ($(id)) $(id).disabled = disabled; }
  async function publish(plain) {
    if (inFlight) return;
    const earlier = doneUrls();
    if (earlier) { say("status", "この依頼はすでに公開済みです。"); say("urls", earlier.join("\n")); show("urls", true); return; }
    inFlight = true; setButtons(true);
    say("status", "暗号化して公開しています…");
    try {
      const state = await M.cachedEnvelope(localStorage, envKey, plain,
                                           () => M.encryptAnswer(CFG.publicJwk, plain, job, token, true));
      if (state.urls.length) say("status", "前回の暗号化した内容の続きから公開しています…");
      const save = () => localStorage.setItem(envKey, JSON.stringify(state));
      await M.publishEnvelope(CFG.telegraphApi, job, token, state.env, undefined, state, save);
      localStorage.setItem(doneKey, JSON.stringify(state.urls));
      say("urls", state.urls.join("\n")); show("urls", true);
      say("status", "公開しました。この依頼は完了です。");
      setButtons(true);
    } catch (e) {
      say("status", String(e && e.message || e) + "（もう一度ボタンを押すと、続きから公開します）");
      setButtons(false);
    } finally { inFlight = false; }
  }
  async function showKey(bytes) {
    say("keycode", await M.keyCode(bytes)); show("keyBox", true);
  }

  async function setup() {
    show("setupBox", true);
    const existing = await storedKey();
    if (existing) { await showKey(existing); show("publishSetup", true); show("makeKey", false); show("remakeKey", true); }
    $("makeKey").onclick = async () => {
      await saveKey(M.randomKey(), true); await showKey(await storedKey());
      show("makeKey", false); show("publishSetup", true); show("remakeKey", true);
    };
    let armed = null;
    const label = $("remakeKey").textContent;
    $("remakeKey").onclick = async () => {
      if (!armed) {
        $("remakeKey").textContent = "本当に作り直す（今の鍵は使えなくなります）";
        armed = setTimeout(() => { armed = null; $("remakeKey").textContent = label; }, 10000);
        return;
      }
      clearTimeout(armed); armed = null; $("remakeKey").textContent = label;
      M.clearEnvelopeCache(localStorage);  // a cached envelope would still carry the old key code
      await saveKey(M.randomKey(), true); await showKey(await storedKey());
    };
    $("publishSetup").onclick = async () => {
      const key = await storedKey();
      if (!key) return;
      await publish("MUSEIO-KEY v1\n" + (await M.keyCode(key)) + "\n");
    };
  }

  async function fetchBrief() {
    const raw = "https://gist.githubusercontent.com/" + encodeURIComponent(CFG.gistOwner) + "/" + encodeURIComponent(gist) + "/raw/" +
      encodeURIComponent(job) + ".mp1?t=" + Date.now();
    try {
      const r = await fetch(raw, { cache: "no-store" });
      if (r.ok) return await r.text();
    } catch (e) { /* fall through to the API */ }
    const r = await fetch("https://api.github.com/gists/" + encodeURIComponent(gist));
    if (!r.ok) throw new Error("依頼文を取得できません（HTTP " + r.status + "）");
    const f = (await r.json()).files[job + ".mp1"];
    if (!f) throw new Error("依頼文のファイルが見つかりません");
    return f.content;
  }
  async function jobMode() {
    show("jobBox", true);
    if (doneUrls()) { say("status", "この依頼はすでに公開済みです。"); say("urls", doneUrls().join("\n")); show("urls", true); return; }
    let key = await storedKey();
    if (!key) { show("keyAsk", true); show("noKey", true); }
    const run = async (typed) => {
      try {
        const env = await fetchBrief();
        if (!typed) key = M.keyForKid(localStorage, M.briefKid(env)) || key;  // the brief's own key, if we have it
        const text = await M.decryptBrief(env, key, job, token);
        say("brief", text);
        if (typed) { try { await saveKey(key, false); } catch (e) { /* storage problem: the brief is already read */ } }
        show("keyAsk", false); show("answerBox", true); show("noKey", false);
        say("status", "依頼文を読み込みました。");
      } catch (e) {
        say("status", String(e && e.message || e));
        if (e && e.noDecompress) return;  // not a key problem: do not suggest NOKEY
        if (e && e.kidMismatch) show("keyAsk", true);
        show("noKey", true);
      }
    };
    if (key) await run();
    $("useKey").onclick = async () => {
      try { key = await M.parseKeyCode($("keyInput").value); } catch (e) { say("status", e.message); show("noKey", true); return; }
      await run(true);
    };
    $("publish").onclick = () => {
      const text = $("answer").value;
      if (!text.trim()) { say("status", "回答が空です。"); return; }
      publish(text);
    };
    $("noKey").onclick = () => publish("MUSEIO-NOKEY v1");
  }

  async function boot() {
    try { await resolveFromBoard(); } catch (e) { /* checkParams reports the missing token */ }
    if (!checkParams()) return;
    if (mode === "setup") await setup();
    else if (mode === "job") await jobMode();
    else say("status", "mode が正しくありません（setup または job）。");
  }
  document.addEventListener("DOMContentLoaded", () => { boot().catch((e) => say("status", String(e && e.message || e))); });
})();

if (typeof module !== "undefined") module.exports = MUSEIO;
