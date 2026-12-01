// Stream Cipher Lab - Node.js backend (no npm packages needed, only built-in modules)
// Run with:  node server.js   then open http://localhost:3000
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;

/* ---------- cipher helpers (same logic as the browser version) ---------- */
const bytes = s => Buffer.from(String(s ?? ""), "utf8");
const hex = b => [...b].map(x => x.toString(16).padStart(2, "0")).join(" ");
const vis = b => [...b].map(c => (c >= 32 && c < 127 ? String.fromCharCode(c) : "·")).join("");

// Toy keystream: linear congruential generator (insecure on purpose)
function ks(seed, n) {
  let s = seed & 0x7fffffff;
  const o = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    s = (Math.imul(1103515245, s) + 12345) & 0x7fffffff;
    o[i] = (s >>> 16) & 255;
  }
  return o;
}
function xor(a, b) {
  const n = Math.min(a.length, b.length), o = new Uint8Array(n);
  for (let i = 0; i < n; i++) o[i] = a[i] ^ b[i];
  return o;
}
const en = (m, seed) => xor(m, ks(seed, m.length));

/* ---------- LFSR helpers ---------- */
function lfsrBits(seed, taps, n) {
  let st = seed.slice(), o = [];
  for (let i = 0; i < n; i++) {
    let f = 0;
    for (const t of taps) f ^= st[t - 1];
    o.push(st[7]);
    st = [f, ...st.slice(0, 7)];
  }
  return o;
}
function lfsrPeriod(seed, taps) {
  let st = seed.slice(), n = 0, ones = 0;
  const key = seed.join("");
  do {
    let f = 0;
    for (const t of taps) f ^= st[t - 1];
    ones += st[7];
    st = [f, ...st.slice(0, 7)];
    n++;
  } while (st.join("") !== key && n < 300);
  return { period: n, ones, returnsToSeed: st.join("") === key };
}
// Berlekamp-Massey over GF(2): finds the shortest LFSR that produces the bits
function bm(s) {
  const n = s.length;
  let c = new Array(n + 1).fill(0), b = new Array(n + 1).fill(0);
  c[0] = b[0] = 1;
  let L = 0, m = -1;
  for (let i = 0; i < n; i++) {
    let d = s[i];
    for (let j = 1; j <= L; j++) d ^= c[j] & s[i - j];
    if (d) {
      const t = c.slice(), sh = i - m;
      for (let j = 0; j + sh <= n; j++) c[j + sh] ^= b[j];
      if (2 * L <= i) { L = i + 1 - L; m = i; b = t; }
    }
  }
  return { L, c: c.slice(0, L + 1) };
}
function extend(obs, c, L, total) {
  const q = obs.slice();
  for (let i = q.length; i < total; i++) {
    let v = 0;
    for (let j = 1; j <= L; j++) if (c[j]) v ^= q[i - j];
    q.push(v);
  }
  return q;
}

/* ---------- input checks ---------- */
function num(v, name = "seed") {
  const n = Math.floor(Number(v));
  if (!Number.isFinite(n) || n < 0) throw new Error(name + " must be a non-negative number");
  return n;
}
function text(v, name, max = 1000) {
  if (typeof v !== "string" || !v.length) throw new Error(name + " must be a non-empty text");
  if (v.length > max) throw new Error(name + " is too long (max " + max + " characters)");
  return v;
}

/* ---------- API routes ---------- */
const routes = {
  "GET /api/health": () => ({ status: "ok", service: "stream-cipher-lab" }),

  // Tab 1: encrypt and decrypt
  "POST /api/encrypt": b => {
    const m = bytes(text(b.message, "message")), s = num(b.seed);
    const d = b.decryptSeed === undefined ? s : num(b.decryptSeed, "decryptSeed");
    const k = ks(s, m.length), c = xor(m, k), p = en(c, d);
    let ones = 0;
    for (const x of k) { let v = x; while (v) { ones += v & 1; v >>= 1; } }
    return {
      messageHex: hex(m), keystreamHex: hex(k), cipherHex: hex(c),
      decrypted: vis(p), recovered: s === d,
      keystreamOnes: ones, keystreamZeros: k.length * 8 - ones
    };
  },

  // Tab 2: keystream reuse
  "POST /api/keystream-reuse": b => {
    const m1 = bytes(text(b.message1, "message1")), m2 = bytes(text(b.message2, "message2")), s = num(b.seed);
    const mode = b.mode || "same";
    if (!["same", "diff", "nonce"].includes(mode)) throw new Error("mode must be same, diff or nonce");
    let k1 = s, k2 = s;
    if (mode === "diff") k2 = s + 1;
    else if (mode === "nonce") { k1 = s + 1000003; k2 = s + 2000006; }
    const c1 = en(m1, k1), c2 = en(m2, k2), x = xor(c1, c2), mx = xor(m1, m2);
    const leaks = hex(x) === hex(mx);
    const out = {
      mode, c1Hex: hex(c1), c2Hex: hex(c2), c1xorc2Hex: hex(x), m1xorm2Hex: hex(mx),
      leaks, recoveredM2: vis(xor(x, m1)), cribMatches: []
    };
    const cr = bytes(b.crib || "");
    if (cr.length && cr.length <= x.length) {
      for (let i = 0; i + cr.length <= x.length; i++) {
        const t = xor(x.slice(i, i + cr.length), cr);
        if ([...t].every(v => v === 32 || (v >= 65 && v <= 90) || (v >= 97 && v <= 122)))
          out.cribMatches.push({ offset: i, text: vis(t) });
      }
    }
    return out;
  },

  // Tab 3: bit flipping
  "POST /api/bitflip": b => {
    const a = bytes(text(b.original, "original")), w = bytes(text(b.wanted, "wanted")), s = num(b.seed);
    if (a.length !== w.length) throw new Error("original and wanted must have the same length (" + a.length + " and " + w.length + ")");
    const c = en(a, s), d = xor(a, w), f = xor(c, d);
    return {
      cipherHex: hex(c), deltaHex: hex(d), forgedHex: hex(f),
      receiverSees: vis(en(f, s)), authenticated: false
    };
  },

  // Tab 4: seed recovery by brute force (takes a few seconds)
  "POST /api/attack/seed": b => {
    const seed = Math.min(16777215, num(b.seed)), m = bytes(text(b.message, "message")), kn = bytes(text(b.known, "known"));
    const ct = en(m, seed), n = Math.min(kn.length, ct.length);
    const k = xor(kn.slice(0, n), ct.slice(0, n)), f = k[0], t0 = Date.now();
    let found = null, tried = 16777216;
    for (let s = 0; s < 16777216; s++) {
      if ((((Math.imul(1103515245, s) + 12345) & 0xffffff) >>> 16) !== f) continue;
      const t = ks(s, n);
      let ok = true;
      for (let i = 0; i < n; i++) if (t[i] !== k[i]) { ok = false; break; }
      if (ok) { found = s; tried = s + 1; break; }
    }
    return {
      cipherHex: hex(ct), knownKeystreamHex: hex(k), foundSeed: found, candidatesTried: tried,
      seconds: (Date.now() - t0) / 1000,
      decrypted: found === null ? null : vis(en(ct, found))
    };
  },

  // Tab 5: LFSR keystream, period, and Berlekamp-Massey attack
  "POST /api/lfsr": b => {
    if (typeof b.seed !== "string" || !/^[01]{8}$/.test(b.seed) || !/1/.test(b.seed))
      throw new Error("seed must be exactly 8 bits (0 or 1) and not all zero");
    const seed = [...b.seed].map(Number);
    const taps = Array.isArray(b.taps) ? [...new Set(b.taps.map(Number))] : [];
    if (!taps.length || taps.some(t => !Number.isInteger(t) || t < 1 || t > 8)) throw new Error("taps must be a list of stages from 1 to 8");
    const msg = bytes(typeof b.message === "string" ? b.message.slice(0, 16) : "");
    const bits = lfsrBits(seed, taps, 8 * msg.length), kb = new Uint8Array(msg.length);
    for (let i = 0; i < msg.length; i++) kb[i] = parseInt(bits.slice(8 * i, 8 * i + 8).join(""), 2);
    const c = xor(msg, kb);
    const P = lfsrPeriod(seed, taps);
    const obs = lfsrBits(seed, taps, 16), act = lfsrBits(seed, taps, 48), r = bm(obs);
    const pred = extend(obs, r.c, r.L, 48);
    const rec = [];
    for (let j = 1; j <= r.L; j++) if (r.c[j]) rec.push("s[i-" + j + "]");
    return {
      period: P.returnsToSeed ? P.period : null, onesInPeriod: P.ones, maximal: P.returnsToSeed && P.period === 255,
      keystreamHex: hex(kb), cipherHex: hex(c), decrypted: vis(xor(c, kb)),
      attack: {
        observedBits: obs.join(""), linearComplexity: r.L,
        recurrence: rec.length ? "s[i] = " + rec.join(" xor ") : null,
        predictedAllMatch: pred.join("") === act.join("")
      }
    };
  }
};

/* ---------- tiny HTTP server ---------- */
function readBody(req) {
  return new Promise((resolve, reject) => {
    let d = "";
    req.on("data", chunk => {
      d += chunk;
      if (d.length > 100000) { reject(new Error("Request body too large")); req.destroy(); }
    });
    req.on("end", () => {
      try { resolve(d ? JSON.parse(d) : {}); } catch { reject(new Error("Invalid JSON")); }
    });
  });
}
function send(res, status, obj, type = "application/json; charset=utf-8") {
  res.writeHead(status, {
    "Content-Type": type,
    "Access-Control-Allow-Origin": "*",          // lets a GitHub Pages frontend call this server
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(type.startsWith("application/json") ? JSON.stringify(obj) : obj);
}

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  if (req.method === "OPTIONS") return send(res, 204, "", "text/plain");

  // serve the lab page (only this one file, so no other files can be read)
  if (req.method === "GET" && (url === "/" || url === "/index.html")) {
    return fs.readFile(path.join(__dirname, "index.html"), (err, data) => {
      if (err) return send(res, 404, { error: "index.html not found next to server.js" });
      send(res, 200, data, "text/html; charset=utf-8");
    });
  }

  const handler = routes[req.method + " " + url];
  if (!handler) return send(res, 404, { error: "Not found" });
  try {
    const body = req.method === "POST" ? await readBody(req) : {};
    send(res, 200, handler(body));
  } catch (e) {
    send(res, 400, { error: e.message });
  }
});

server.listen(PORT, () => console.log("Stream Cipher Lab running at http://localhost:" + PORT));
