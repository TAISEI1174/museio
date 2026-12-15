// Tests for the crypto/publish core of museio.js. Run: node --test tests/
// No network: Telegraph is faked. Needs Node 20+ (WebCrypto, CompressionStream).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../museio.js", import.meta.url), "utf8");
const context = vm.createContext({
  crypto: globalThis.crypto, TextEncoder, TextDecoder, btoa, atob, Blob, Response, URLSearchParams,
  CompressionStream, DecompressionStream, fetch: () => { throw new Error("network not allowed in tests"); },
});
vm.runInContext(source + "\nglobalThis.MUSEIO = MUSEIO;", context);
const M = context.MUSEIO;

class MemoryStorage {
  constructor() { this.map = new Map(); }
  get length() { return this.map.size; }
  key(i) { return [...this.map.keys()][i] ?? null; }
  getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
  setItem(k, v) { this.map.set(k, String(v)); }
  removeItem(k) { this.map.delete(k); }
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

// ---------------------------------------------------------------- encodings

test("base64url round-trips all byte values and rejects bad input", () => {
  const bytes = new Uint8Array(256).map((_, i) => i);
  const text = M.b64uEnc(bytes);
  assert.match(text, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual([...M.b64uDec(text)], [...bytes]);
  assert.throws(() => M.b64uDec("a+b/"), /bad base64url/);
});

test("base32 round-trips and rejects bad characters", () => {
  const key = M.randomKey();
  assert.deepEqual([...M.unb32(M.b32(key))], [...key]);
  assert.throws(() => M.unb32("ABC1"), /bad base32/);
});

// ---------------------------------------------------------------- key codes

test("key code round-trips, tolerates spaces/lowercase, and catches a typo", async () => {
  const key = M.randomKey();
  const code = await M.keyCode(key);
  assert.match(code, /^([A-Z2-7]{4}-){13}[A-Z2-7]{4}$/);
  assert.deepEqual([...await M.parseKeyCode(code)], [...key]);
  assert.deepEqual([...await M.parseKeyCode(code.toLowerCase().replace(/-/g, " "))], [...key]);

  const chars = code.replace(/-/g, "").split("");
  chars[10] = chars[10] === "A" ? "B" : "A";
  await assert.rejects(M.parseKeyCode(chars.join("")), /チェック文字/);
  await assert.rejects(M.parseKeyCode("TOO-SHORT"), /形式/);
});

test("key ids are 16 hex chars and differ per key", async () => {
  const a = await M.keyKid(M.randomKey()), b = await M.keyKid(M.randomKey());
  assert.match(a, /^[0-9a-f]{16}$/);
  assert.notEqual(a, b);
});

// ---------------------------------------------------------------- brief envelopes

for (const compress of [true, false]) {
  test(`brief round-trips (compress=${compress}) including Japanese text`, async () => {
    const key = M.randomKey();
    const text = "依頼文 ✓ " + "x".repeat(5000);
    const env = await M.encryptBrief(key, text, "MJ-1", "tok", compress);
    assert.ok(env.startsWith("MP1."));
    assert.equal(await M.decryptBrief(env, key, "MJ-1", "tok"), text);
    assert.equal(M.briefKid(env), await M.keyKid(key));
  });
}

test("brief is bound to its job and token (AAD)", async () => {
  const key = M.randomKey();
  const env = await M.encryptBrief(key, "secret", "MJ-1", "tok", true);
  await assert.rejects(M.decryptBrief(env, key, "MJ-2", "tok"), /復号できません/);
  await assert.rejects(M.decryptBrief(env, key, "MJ-1", "other"), /復号できません/);
});

test("brief with another key reports a key mismatch, not garbage", async () => {
  const env = await M.encryptBrief(M.randomKey(), "secret", "MJ-1", "tok", true);
  await assert.rejects(M.decryptBrief(env, M.randomKey(), "MJ-1", "tok"), (e) => e.kidMismatch === true);
});

test("tampered ciphertext is rejected", async () => {
  const key = M.randomKey();
  const env = await M.encryptBrief(key, "secret", "MJ-1", "tok", false);
  const obj = JSON.parse(dec.decode(M.b64uDec(env.slice(4))));
  const ct = M.b64uDec(obj.ct); ct[0] ^= 1; obj.ct = M.b64uEnc(ct);
  const forged = "MP1." + M.b64uEnc(enc.encode(JSON.stringify(obj)));
  await assert.rejects(M.decryptBrief(forged, key, "MJ-1", "tok"), /復号できません/);
});

test("a non-envelope or an answer envelope is not accepted as a brief", async () => {
  await assert.rejects(M.decryptBrief("hello", M.randomKey(), "j", "t"), /形式/);
  assert.equal(M.briefKid("hello"), null);
});

// ---------------------------------------------------------------- answer envelopes (ECDH to ccorch)

async function openAnswer(privateKey, envelope, job, token) {
  // What ccorch does with its private key: ECDH(ephemeral) -> HKDF -> AES-GCM.
  const obj = JSON.parse(dec.decode(M.b64uDec(envelope.slice(4))));
  assert.equal(obj.t, "a");
  assert.equal(obj.alg, "ECDH-P256-HKDF-SHA256-A256GCM");
  const epk = await subtle.importKey("raw", M.b64uDec(obj.epk), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: epk }, privateKey, 256);
  const hk = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const keyBytes = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("museio v1 answer") }, hk, 256);
  const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  let body = new Uint8Array(await subtle.decrypt(
    { name: "AES-GCM", iv: M.b64uDec(obj.iv), additionalData: enc.encode(`${job}|${token}|a`) }, key, M.b64uDec(obj.ct)));
  if (obj.z === "deflate-raw") {
    body = new Uint8Array(await new Response(new Blob([body]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer());
  }
  return dec.decode(body);
}

test("answer is readable only with ccorch's private key and the right job", async () => {
  const pair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", pair.publicKey);
  const text = "回答 " + "y".repeat(40000);
  const env = await M.encryptAnswer({ x: jwk.x, y: jwk.y }, text, "MJ-9", "tok", true);
  assert.equal(await openAnswer(pair.privateKey, env, "MJ-9", "tok"), text);
  await assert.rejects(openAnswer(pair.privateKey, env, "MJ-8", "tok"));

  const other = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  await assert.rejects(openAnswer(other.privateKey, env, "MJ-9", "tok"));
});

// ---------------------------------------------------------------- publishing (Telegraph faked)

function fakeTelegraph({ failAtPage = null } = {}) {
  const calls = [];
  let pages = 0;
  const fetchFn = async (url, init) => {
    const method = url.split("/").pop();
    const fields = Object.fromEntries(init.body);
    calls.push({ method, fields });
    if (method === "createAccount") return new Response(JSON.stringify({ ok: true, result: { access_token: "AT" } }));
    pages += 1;
    if (pages === failAtPage) return new Response(JSON.stringify({ ok: false, error: "FLOOD_WAIT_5" }));
    return new Response(JSON.stringify({ ok: true, result: { url: `https://telegra.ph/p${pages}` } }));
  };
  return { fetchFn, calls };
}

test("chunks split long envelopes and keep an empty one as a single part", () => {
  assert.deepEqual([...M.chunks("")], [""]);  // spread: arrays from the vm realm
  assert.equal(M.chunks("a".repeat(65000)).length, 3);
  assert.equal(M.chunks("a".repeat(65000)).join(""), "a".repeat(65000));
});

test("publishEnvelope posts every part with job, token and part numbers", async () => {
  const { fetchFn, calls } = fakeTelegraph();
  const urls = await M.publishEnvelope("https://api.telegra.ph", "MJ-1", "tok", "z".repeat(61000), fetchFn);
  assert.equal(urls.length, 3);
  const pages = calls.filter((c) => c.method === "createPage");
  assert.deepEqual(pages.map((p) => p.fields.title), ["MJ-1-tok", "MJ-1-tok-p2", "MJ-1-tok-p3"]);
  assert.match(pages[2].fields.content, /part: 3\/3/);
});

test("publishEnvelope resumes after a failure without re-posting finished parts", async () => {
  const state = { urls: [] };
  const first = fakeTelegraph({ failAtPage: 2 });
  await assert.rejects(M.publishEnvelope("https://api", "MJ-1", "tok", "z".repeat(61000), first.fetchFn, state), /FLOOD_WAIT/);
  assert.equal(state.urls.length, 1);

  const second = fakeTelegraph();
  const urls = await M.publishEnvelope("https://api", "MJ-1", "tok", "z".repeat(61000), second.fetchFn, state);
  assert.equal(urls.length, 3);
  const retried = second.calls.filter((c) => c.method === "createPage").map((c) => c.fields.title);
  assert.deepEqual(retried, ["MJ-1-tok-p2", "MJ-1-tok-p3"]);
});

test("a non-JSON Telegraph reply becomes a readable error", async () => {
  const fetchFn = async () => new Response("<html>502</html>");
  await assert.rejects(M.publishEnvelope("https://api", "j", "t", "x", fetchFn), /Telegraph: <html>502/);
});

// ---------------------------------------------------------------- local storage

test("cachedEnvelope reuses the envelope only for the same plaintext", async () => {
  const storage = new MemoryStorage();
  let made = 0;
  const make = async () => `env${++made}`;
  const a = await M.cachedEnvelope(storage, "museio_env_MJ-1", "hello", make);
  const b = await M.cachedEnvelope(storage, "museio_env_MJ-1", "hello", make);
  const c = await M.cachedEnvelope(storage, "museio_env_MJ-1", "changed", make);
  assert.equal(a.env, "env1");
  assert.equal(b.env, "env1");
  assert.equal(c.env, "env2");
  storage.setItem("other", "keep");
  M.clearEnvelopeCache(storage);
  assert.equal(storage.getItem("museio_env_MJ-1"), null);
  assert.equal(storage.getItem("other"), "keep");
});

test("key store keeps old keys, and an older typed key does not replace the current one", async () => {
  const storage = new MemoryStorage();
  const k1 = M.randomKey(), k2 = M.randomKey();
  const kid1 = await M.addKey(storage, k1, false);
  const kid2 = await M.addKey(storage, k2, true);
  await M.addKey(storage, k1, false);
  assert.deepEqual([...M.currentKey(storage)], [...k2]);
  assert.deepEqual([...M.keyForKid(storage, kid1)], [...k1]);
  assert.deepEqual([...M.keyForKid(storage, kid2)], [...k2]);
  assert.equal(M.keyForKid(storage, "nope"), null);
});

test("key store migrates the old single-key entry", async () => {
  const storage = new MemoryStorage();
  const key = M.randomKey();
  const kid = await M.keyKid(key);
  storage.setItem("museio_brief_key", JSON.stringify({ kid, key: M.b64uEnc(key) }));
  assert.deepEqual([...M.currentKey(storage)], [...key]);
  assert.equal(storage.getItem("museio_brief_key"), null);
});

test("a corrupt key store is treated as empty instead of crashing", () => {
  const storage = new MemoryStorage();
  storage.setItem("museio_brief_keys", "{not json");
  assert.equal(M.currentKey(storage), null);
});
