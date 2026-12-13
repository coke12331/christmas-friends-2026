// 冬夜星光 · Cloudflare Pages Advanced Mode 后端 (_worker.js)
// KV 绑定名: DB
// 必须通过 Cloudflare Pages Secrets / 环境变量配置:
//   INVITE_CODE  —— 邀请码 (服务端忽略大小写比对)
//   SECRET       —— Token 签名密钥 (建议 32+ 字节随机十六进制串)
// 可选环境变量:
//   ALLOWED_ORIGINS —— 逗号分隔的额外允许跨域 Origin (例如自定义域名)

const TOKEN_TTL_MS = 180 * 24 * 60 * 60 * 1000; // 180 天
const AUTH_FAIL_LIMIT = 15; // 5 分钟内单 IP 最大认证失败次数
const AUTH_FAIL_WINDOW_SEC = 300;
const PBKDF2_ITERATIONS = 100000;
const PBKDF2_ALGO = "pbkdf2-sha256-100k";

const STAR_PALETTE = [
  "#f3d79c", "#f0ab9d", "#a6c9e6", "#a9dcc8",
  "#c9b8f0", "#f2bd85", "#fbeab8", "#f3b9cf"
];
const VALID_WISH_TAGS = new Set(["圣诞心愿", "跨年愿望", "给兄弟的话", "高中碎片"]);
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

const enc = new TextEncoder();
const dec = new TextDecoder();

function safeColor(c, fallback = "#f3d79c") {
  return typeof c === "string" && HEX_COLOR_RE.test(c) ? c : fallback;
}

function normalizeName(raw) {
  return String(raw || "")
    .normalize("NFKC")
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function isValidName(name) {
  if (name.length < 2 || name.length > 16) return false;
  if (/[:/\\<>]/.test(name)) return false;
  return true;
}

function getBeijingParts(ms = Date.now()) {
  const d = new Date(ms + 8 * 3600 * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  const year = String(d.getUTCFullYear());
  const text = `${year}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  return { year, text, ms };
}

function pickStarColor(name) {
  let h = 2166136261;
  for (let i = 0; i < name.length; i++) {
    h ^= name.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return STAR_PALETTE[(h >>> 0) % STAR_PALETTE.length];
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const reqOrigin = new URL(request.url).origin;
  const extra = String((env && env.ALLOWED_ORIGINS) || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const allowed =
    !origin ||
    origin === reqOrigin ||
    origin === "https://coke12331.github.io" ||
    extra.includes(origin) ||
    /^https:\/\/([a-z0-9-]+\.)?[a-z0-9-]+\.pages\.dev$/.test(origin) ||
    /^https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/.test(origin) ||
    /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);

  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    Vary: "Origin",
  };
  if (origin && allowed) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
}

function json(request, env, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      ...corsHeaders(request, env),
    },
  });
}

function fail(request, env, message, status) {
  return json(request, env, { error: message }, status);
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64url(bytes) {
  let bin = "";
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function pbkdf2Hex(password, saltHex) {
  const keyMat = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(saltHex), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMat,
    256
  );
  return toHex(bits);
}

async function hmac(secret, text) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return crypto.subtle.sign("HMAC", key, enc.encode(text));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function makeToken(secret, name) {
  const payload = b64url(enc.encode(JSON.stringify({ name, exp: Date.now() + TOKEN_TTL_MS })));
  const sig = b64url(await hmac(secret, payload));
  return `${payload}.${sig}`;
}

async function verifyToken(secret, token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;
  const expected = b64url(await hmac(secret, payload));
  if (!timingSafeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(dec.decode(b64urlDecode(payload)));
    if (!data.name || !data.exp || data.exp < Date.now()) return null;
    return String(data.name);
  } catch {
    return null;
  }
}

async function readBody(request) {
  try {
    const text = await request.text();
    if (!text || enc.encode(text).length > 32 * 1024) return null;
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function getRateLimitKey(request) {
  const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "unknown";
  return `rl:auth:${(await sha256Hex(ip)).slice(0, 20)}`;
}

async function isRateLimited(env, rlKey) {
  try {
    const raw = await env.DB.get(rlKey);
    return raw ? Number(raw) >= AUTH_FAIL_LIMIT : false;
  } catch {
    return false;
  }
}

async function recordAuthFailure(env, rlKey) {
  try {
    const raw = await env.DB.get(rlKey);
    const next = (raw ? Number(raw) : 0) + 1;
    await env.DB.put(rlKey, String(next), { expirationTtl: AUTH_FAIL_WINDOW_SEC });
  } catch { /* non-blocking */ }
}



function formatCNTime(ms) {
  const d = new Date(ms + 8 * 3600 * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

async function checkRateLimit(kv, key, limit, windowSec) {
  try {
    const now = Math.floor(Date.now() / 1000);
    const raw = await kv.get(key);
    let rec = raw ? JSON.parse(raw) : null;
    if (!rec || now - rec.start >= windowSec) rec = { start: now, count: 0 };
    if (rec.count >= limit) return false;
    rec.count += 1;
    await kv.put(key, JSON.stringify(rec), { expirationTtl: Math.max(60, windowSec) });
    return true;
  } catch { return true; }
}

async function listAllKeys(kv, prefix) {
  const keys = [];
  let cursor;
  for (let page = 0; page < 20; page++) {
    const res = await kv.list({ prefix, cursor, limit: 1000 });
    if (res && Array.isArray(res.keys)) keys.push(...res.keys);
    if (!res || res.list_complete || !res.cursor) break;
    cursor = res.cursor;
  }
  return keys;
}

function defaultYearTemplate(yr) {
  if (yr === "2026") {
    return {
      title: "2026 · 高中冬夜与星光",
      summary: "这一年我们一起熬过晚自习、吹过操场的风，也把所有人的名字挂进了同一棵圣诞树里。",
      stars: [
        {
          name: "柳政宇",
          note: "这是我点亮的第一颗星光，后面的位置留给每一个来到这里的兄弟和朋友！",
          litAt: "2026-12-12 15:00",
          litMs: Date.parse("2026-12-12T07:00:00Z"),
          color: "#f3d79c",
        },
      ],
      wishes: [
        {
          id: "w_2026_1",
          author: "柳政宇",
          tag: "给兄弟的话",
          text: "欢迎来到我为你们搭的小天地！点亮属于你的那颗星光，也可以在页面最下方展开写下你的专属寄语，以后每年我们都回来看看。",
          time: "2026-12-12 15:05",
          createdMs: Date.parse("2026-12-12T07:05:00Z"),
          likes: 1,
          likedByMe: false,
        },
      ],
    };
  }
  if (yr === "2025") {
    return {
      title: "2025 · 往年记忆归档示例",
      summary: "往年的回忆录会像这样按年份永久留存——记录那一年一起点亮星光的名字、写下的愿望与青春碎片。",
      stars: [
        {
          name: "柳政宇",
          note: "2025年的冬天很快过去，希望明年我们还在彼此身边。",
          litAt: "2025-12-24 22:30",
          litMs: Date.parse("2025-12-24T14:30:00Z"),
          color: "#f3d79c",
        },
      ],
      wishes: [
        {
          id: "w_2025_1",
          author: "柳政宇",
          tag: "跨年愿望",
          text: "愿2026年的每一次考试都不留遗憾，愿我们永远是彼此最铁的后盾！",
          time: "2025-12-31 23:55",
          createdMs: Date.parse("2025-12-31T15:55:00Z"),
          likes: 3,
          likedByMe: false,
        },
      ],
    };
  }
  return {
    title: `${yr} · 我们的星光之年`,
    summary: `记录 ${yr} 年一起点亮的每一颗星光与心愿。`,
    stars: [],
    wishes: [],
  };
}

function safeParseJson(raw) {
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

async function aggregateState(env, viewerName, currentYear) {
  const [legacyRaw, starKeyList, wishKeyList, likeKeyList, sparkKeyList, blessKeyList, capsuleKeyList, wordKeyList, secretKeyList, userRaw] = await Promise.all([
    env.DB.get("state:years"),
    listAllKeys(env.DB, "star:"),
    listAllKeys(env.DB, "wish:"),
    listAllKeys(env.DB, "like:"),
    listAllKeys(env.DB, "spark:"),
    listAllKeys(env.DB, "bless:"),
    listAllKeys(env.DB, "capsule:"),
    listAllKeys(env.DB, "word:"),
    listAllKeys(env.DB, "secret:"),
    env.DB.get(`user:${viewerName}`),
  ]);

  const yearsMap = {};
  const ensureYear = (yr) => {
    if (!/^\d{4}$/.test(yr)) return null;
    if (!yearsMap[yr]) {
      const tpl = defaultYearTemplate(yr);
      yearsMap[yr] = {
        title: tpl.title,
        summary: tpl.summary,
        starsByName: new Map(),
        wishesById: new Map(),
      };
      for (const s of tpl.stars) yearsMap[yr].starsByName.set(s.name, { ...s });
      for (const w of tpl.wishes) {
        yearsMap[yr].wishesById.set(w.id, { ...w, baseLikes: Number(w.likes) || 0, splitLikes: 0, likedByMe: false });
      }
    }
    return yearsMap[yr];
  };

  ensureYear("2025");
  ensureYear("2026");
  ensureYear(currentYear);

  // 1) Merge any legacy state:years data so existing records are 100% preserved
  const legacyYears = safeParseJson(legacyRaw);
  if (legacyYears && typeof legacyYears === "object" && !Array.isArray(legacyYears)) {
    for (const [yr, yObj] of Object.entries(legacyYears)) {
      const bucket = ensureYear(yr);
      if (!bucket || !yObj || typeof yObj !== "object") continue;
      if (typeof yObj.title === "string" && yObj.title.trim()) bucket.title = yObj.title.trim().slice(0, 60);
      if (typeof yObj.summary === "string" && yObj.summary.trim()) bucket.summary = yObj.summary.trim().slice(0, 240);
      if (Array.isArray(yObj.stars)) {
        for (const s of yObj.stars) {
          if (!s || typeof s.name !== "string") continue;
          const nm = normalizeName(s.name);
          if (!nm) continue;
          bucket.starsByName.set(nm, {
            name: nm,
            note: String(s.note || "").slice(0, 140),
            litAt: String(s.litAt || yr).slice(0, 24),
            litMs: Number(s.litMs) || 0,
            color: safeColor(s.color, pickStarColor(nm)),
          });
        }
      }
      if (Array.isArray(yObj.wishes)) {
        for (const w of yObj.wishes) {
          if (!w || typeof w.id !== "string" || typeof w.text !== "string") continue;
          const id = w.id.slice(0, 64);
          bucket.wishesById.set(id, {
            id,
            author: normalizeName(w.author || "匿名"),
            tag: VALID_WISH_TAGS.has(w.tag) ? w.tag : "圣诞心愿",
            text: String(w.text).slice(0, 180),
            time: String(w.time || "").slice(0, 24),
            createdMs: Number(w.createdMs) || 0,
            baseLikes: Math.max(0, Math.floor(Number(w.likes) || 0)),
            splitLikes: 0,
            likedByMe: false,
          });
        }
      }
    }
  }

  // 2) Fetch all split-key stars & wishes concurrently (split keys always win over legacy)
  const [starVals, wishVals, blessVals, capsuleVals, wordVals, secretVals] = await Promise.all([
    Promise.all(starKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
    Promise.all(wishKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
    Promise.all(blessKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
    Promise.all(capsuleKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
    Promise.all(wordKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
    Promise.all(secretKeyList.map((k) => env.DB.get(k.name).then((v) => [k.name, safeParseJson(v)]))),
  ]);

  for (const [kName, obj] of starVals) {
    if (!obj || typeof obj !== "object") continue;
    const parts = kName.split(":");
    const yr = parts[1];
    const bucket = ensureYear(yr);
    if (!bucket) continue;
    const nm = normalizeName(obj.name);
    if (!nm) continue;
    bucket.starsByName.set(nm, {
      name: nm,
      note: String(obj.note || "").slice(0, 140),
      litAt: String(obj.litAt || yr).slice(0, 24),
      litMs: Number(obj.litMs) || 0,
      color: safeColor(obj.color, pickStarColor(nm)),
    });
  }

  for (const [kName, obj] of wishVals) {
    if (!obj || typeof obj !== "object") continue;
    const parts = kName.split(":");
    const yr = parts[1];
    const bucket = ensureYear(yr);
    if (!bucket || !obj.id || !obj.text) continue;
    const id = String(obj.id).slice(0, 64);
    const existing = bucket.wishesById.get(id);
    bucket.wishesById.set(id, {
      id,
      author: normalizeName(obj.author || "匿名"),
      tag: VALID_WISH_TAGS.has(obj.tag) ? obj.tag : "圣诞心愿",
      text: String(obj.text).slice(0, 180),
      time: String(obj.time || "").slice(0, 24),
      createdMs: Number(obj.createdMs) || 0,
      baseLikes: existing ? existing.baseLikes : 0,
      splitLikes: 0,
      likedByMe: false,
    });
  }

  // 3) Tally independent like keys: like:{year}:{wishId}:{encName}
  const encodedViewer = encodeURIComponent(viewerName);
  for (const k of likeKeyList) {
    const parts = k.name.split(":");
    if (parts.length < 4) continue;
    const yr = parts[1];
    const wishId = parts[2];
    const encUser = parts.slice(3).join(":");
    const bucket = yearsMap[yr];
    if (!bucket) continue;
    const w = bucket.wishesById.get(wishId);
    if (!w) continue;
    w.splitLikes += 1;
    if (encUser === encodedViewer) w.likedByMe = true;
  }

  // 3B) Initialize sparks & blessings on all stars
  for (const bucket of Object.values(yearsMap)) {
    for (const s of bucket.starsByName.values()) {
      if (typeof s.sparks !== "number") s.sparks = 0;
      if (typeof s.sparkedByMe !== "boolean") s.sparkedByMe = false;
      if (!Array.isArray(s.blessings)) s.blessings = [];
    }
  }

  // Tally spark:{year}:{encTarget}:{encViewer}
  for (const k of sparkKeyList) {
    const parts = k.name.split(":");
    if (parts.length < 4) continue;
    const yr = parts[1];
    let targetName = "";
    try { targetName = decodeURIComponent(parts[2]); } catch { continue; }
    const encFrom = parts.slice(3).join(":");
    const bucket = yearsMap[yr];
    if (!bucket) continue;
    const st = bucket.starsByName.get(targetName);
    if (!st) continue;
    st.sparks = (st.sparks || 0) + 1;
    if (encFrom === encodedViewer) st.sparkedByMe = true;
  }

  // Collect bless:{year}:{encTarget}:{id}
  for (const [kName, obj] of blessVals) {
    if (!obj || typeof obj !== "object" || !obj.text) continue;
    const parts = kName.split(":");
    if (parts.length < 4) continue;
    const yr = parts[1];
    let targetName = "";
    try { targetName = decodeURIComponent(parts[2]); } catch { continue; }
    const bucket = yearsMap[yr];
    if (!bucket) continue;
    const st = bucket.starsByName.get(targetName);
    if (!st) continue;
    st.blessings.push({
      id: String(obj.id || parts[3]).slice(0, 64),
      from: normalizeName(obj.from || "匿名"),
      text: String(obj.text).slice(0, 60),
      time: String(obj.time || "").slice(0, 24),
      createdMs: Number(obj.createdMs) || 0,
    });
  }

  // 3C) Compute mutual interaction bonds (A -> B and B -> A via spark or blessing)
  const dirEdgesByYear = {};
  const addEdge = (yr, fromUser, toUser) => {
    if (!fromUser || !toUser || fromUser === toUser) return;
    if (!dirEdgesByYear[yr]) dirEdgesByYear[yr] = new Set();
    dirEdgesByYear[yr].add(`${fromUser}::${toUser}`);
  };
  for (const k of sparkKeyList) {
    const parts = k.name.split(":");
    if (parts.length < 4) continue;
    try {
      addEdge(parts[1], decodeURIComponent(parts.slice(3).join(":")), decodeURIComponent(parts[2]));
    } catch {}
  }
  for (const [kName, obj] of blessVals) {
    if (!obj || typeof obj !== "object") continue;
    const parts = kName.split(":");
    if (parts.length < 4) continue;
    try {
      addEdge(parts[1], normalizeName(obj.from || ""), decodeURIComponent(parts[2]));
    } catch {}
  }

  // Collect server-time-locked Time Capsules & Annual Characters per year
  const capsulesByYear = {};
  const nowServerMs = Date.now();
  for (const [kName, obj] of capsuleVals) {
    if (!obj || typeof obj !== "object") continue;
    const parts = kName.split(":");
    if (parts.length < 3) continue;
    const yr = parts[1];
    ensureYear(yr);
    if (!capsulesByYear[yr]) capsulesByYear[yr] = [];
    const unlockAtMs = Number(obj.unlockAtMs) || Date.parse(`${Number(yr) + 1}-12-24T16:00:00Z`);
    const locked = nowServerMs < unlockAtMs;
    const daysLeft = locked ? Math.max(1, Math.ceil((unlockAtMs - nowServerMs) / 86400000)) : 0;
    capsulesByYear[yr].push({
      author: normalizeName(obj.author || ""),
      title: String(obj.title || `致 ${Number(yr) + 1} 年冬天的信`).slice(0, 32),
      createdAt: String(obj.createdAt || "").slice(0, 24),
      createdMs: Number(obj.createdMs) || 0,
      unlockAtMs,
      locked,
      daysLeft,
      text: locked ? "" : String(obj.text || "").slice(0, 300),
    });
  }

  const wordsByYear = {};
  for (const [kName, obj] of wordVals) {
    if (!obj || typeof obj !== "object" || !obj.char) continue;
    const parts = kName.split(":");
    if (parts.length < 3) continue;
    const yr = parts[1];
    ensureYear(yr);
    if (!wordsByYear[yr]) wordsByYear[yr] = [];
    wordsByYear[yr].push({
      author: normalizeName(obj.author || ""),
      char: String(obj.char).slice(0, 2),
      desc: String(obj.desc || "").slice(0, 40),
      time: String(obj.time || "").slice(0, 24),
      createdMs: Number(obj.createdMs) || 0,
    });
  }

  const secretsByYear = {};
  for (const [kName, obj] of secretVals) {
    if (!obj || typeof obj !== "object" || !obj.target || !obj.text) continue;
    const parts = kName.split(":");
    if (parts.length < 3) continue;
    const yr = parts[1];
    ensureYear(yr);
    if (!secretsByYear[yr]) secretsByYear[yr] = [];
    secretsByYear[yr].push({
      id: String(obj.id || parts.slice(2).join(":")),
      from: normalizeName(obj.from || ""),
      target: normalizeName(obj.target || ""),
      badge: String(obj.badge || "").slice(0, 14),
      text: String(obj.text || "").slice(0, 140),
      time: String(obj.time || "").slice(0, 24),
      createdMs: Number(obj.createdMs) || 0,
    });
  }

  // 4) Serialize clean sorted output
  const years = {};
  for (const [yr, bucket] of Object.entries(yearsMap)) {
    const edgeSet = dirEdgesByYear[yr] || new Set();
    const bonds = [];
    const seenPair = new Set();
    for (const e of edgeSet) {
      const [a, b] = e.split("::");
      if (!a || !b || a === b) continue;
      if (edgeSet.has(`${b}::${a}`)) {
        const pairKey = a < b ? `${a}::${b}` : `${b}::${a}`;
        if (!seenPair.has(pairKey)) {
          seenPair.add(pairKey);
          bonds.push([a, b]);
        }
      }
    }
    const stars = [...bucket.starsByName.values()]
      .sort((a, b) => {
        if (a.litMs !== b.litMs) return (a.litMs || 0) - (b.litMs || 0);
        return a.litAt.localeCompare(b.litAt);
      })
      .map((s) => ({
        name: s.name,
        note: s.note,
        litAt: s.litAt,
        litMs: s.litMs,
        color: s.color,
        sparks: s.sparks || 0,
        sparkedByMe: !!s.sparkedByMe,
        blessings: (s.blessings || [])
          .sort((a, b) => (b.createdMs || 0) - (a.createdMs || 0))
          .slice(0, 20)
          .map(({ id, from, text, time }) => ({ id, from, text, time })),
      }));
    const wishes = [...bucket.wishesById.values()]
      .sort((a, b) => {
        if (b.createdMs !== a.createdMs) return (b.createdMs || 0) - (a.createdMs || 0);
        return b.time.localeCompare(a.time);
      })
      .map((w) => ({
        id: w.id,
        author: w.author,
        tag: w.tag,
        text: w.text,
        time: w.time,
        likes: w.baseLikes + w.splitLikes,
        likedByMe: w.likedByMe,
      }));
    const capsules = (capsulesByYear[yr] || []).sort((a, b) => (b.createdMs || 0) - (a.createdMs || 0));
    const words = (wordsByYear[yr] || []).sort((a, b) => (b.createdMs || 0) - (a.createdMs || 0));
    const secrets = (secretsByYear[yr] || []).sort((a, b) => (b.createdMs || 0) - (a.createdMs || 0));
    years[yr] = {
      title: bucket.title,
      summary: bucket.summary,
      stars,
      wishes,
      bonds,
      capsules,
      words,
      secrets,
    };
  }

  const userObj = safeParseJson(userRaw);
  const myStar = years[currentYear] && years[currentYear].stars.find((s) => s.name === viewerName);
  const myNote = (myStar && myStar.note) || (userObj && typeof userObj.note === "string" ? userObj.note : "");

  return { serverYear: currentYear, currentUser: viewerName, myNote, years };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === "/api/status") {
      const m = env.DB ? await env.DB.get("maintenance") : null;
      return new Response(JSON.stringify({ maintenance: !!m }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    }
    if (env.DB && (await env.DB.get("maintenance"))) {
      if (path.startsWith("/api/")) {
        return new Response(JSON.stringify({ error: "作者正在更新中哟，短时间内无法登录" }), { status: 503, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      }
      return new Response("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><body style='margin:0;background:#0b1026;color:#f5e6c8;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;gap:12px;text-align:center;padding:24px;font-family:sans-serif;box-sizing:border-box'><div style='font-size:28px'>🎄</div><div style='font-size:20px'>作者正在更新中哟</div><div style='opacity:.8'>短时间内无法登录，请稍后再来</div>", { status: 503, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
    }

    // Static assets passthrough on Cloudflare Pages with security headers
    if (!path.startsWith("/api/")) {
      if (env && env.ASSETS) {
        const assetResp = await env.ASSETS.fetch(request);
        const resp = new Response(assetResp.body, assetResp);
        resp.headers.set("X-Content-Type-Options", "nosniff");
        resp.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        return resp;
      }
      return fail(request, env, "接口不存在", 404);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    try {
      const { year: currentYear, text: nowText, ms: nowMs } = getBeijingParts();

      if (path === "/api/health" && request.method === "GET") {
        return json(request, env, { ok: true, serverYear: currentYear });
      }

      const inviteCode = String((env && env.INVITE_CODE) || "").trim().toUpperCase();
      const secret = String((env && env.SECRET) || "").trim();
      if (!env || !env.DB || !inviteCode || !secret) {
        return fail(request, env, "服务端尚未完成环境变量配置（需配置 DB / INVITE_CODE / SECRET）", 503);
      }

      // 1) POST /api/register
      if (path === "/api/register" && request.method === "POST") {
        const rlKey = await getRateLimitKey(request);
        if (await isRateLimited(env, rlKey)) {
          return fail(request, env, "尝试次数过多，请 5 分钟后再试", 429);
        }
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);

        const name = normalizeName(body.name);
        const password = String(body.password || "").trim();
        const invite = String(body.invite || "").trim().toUpperCase();

        if (!isValidName(name)) {
          return fail(request, env, "请输入你的真实姓名（2–16 个字，不含特殊符号）", 400);
        }
        if (password.length < 3 || password.length > 64) {
          return fail(request, env, "密码长度请设置在 3–64 位之间", 400);
        }
        if (!invite || !timingSafeEqual(invite, inviteCode)) {
          await recordAuthFailure(env, rlKey);
          return fail(request, env, "邀请码不正确，请向柳政宇确认邀请码后再登记", 403);
        }

        const key = `user:${name}`;
        if (await env.DB.get(key)) {
          return fail(request, env, `「${name}」已经登记过啦，请切到「已有名字 · 登录」输入密码进入`, 409);
        }

        const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
        const hash = await pbkdf2Hex(password, salt);
        await env.DB.put(
          key,
          JSON.stringify({ name, salt, hash, algo: PBKDF2_ALGO, note: "", createdAt: nowText })
        );
        return json(request, env, { token: await makeToken(secret, name), name });
      }

      // 2) POST /api/login (supports both PBKDF2 and legacy SHA-256 with transparent upgrade)
      if (path === "/api/login" && request.method === "POST") {
        const rlKey = await getRateLimitKey(request);
        if (await isRateLimited(env, rlKey)) {
          return fail(request, env, "尝试次数过多，请 5 分钟后再试", 429);
        }
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);

        const name = normalizeName(body.name);
        const rawPassword = String(body.password || "");
        const password = rawPassword.trim();
        if (!name || password.length < 1 || rawPassword.length > 64) {
          return fail(request, env, "请输入名字和密码", 400);
        }

        const raw = await env.DB.get(`user:${name}`);
        if (!raw) {
          await recordAuthFailure(env, rlKey);
          return fail(request, env, `还没有找到「${name}」的登记记录，请先切换到「首次登记」`, 404);
        }

        const user = safeParseJson(raw);
        if (!user || !user.salt || !user.hash) {
          return fail(request, env, "账号数据异常，请联系柳政宇", 500);
        }

        let valid = false;
        let needsUpgrade = false;
        if (user.algo === PBKDF2_ALGO) {
          const hash = await pbkdf2Hex(password, user.salt);
          valid = timingSafeEqual(hash, user.hash);
        } else {
          // Legacy SHA-256 compatibility check (trimmed or raw)
          const h1 = await sha256Hex(`${user.salt}:${password}`);
          const h2 = rawPassword !== password ? await sha256Hex(`${user.salt}:${rawPassword}`) : "";
          valid = timingSafeEqual(h1, user.hash) || (h2 ? timingSafeEqual(h2, user.hash) : false);
          needsUpgrade = valid;
        }

        if (!valid) {
          await recordAuthFailure(env, rlKey);
          return fail(request, env, "密码不对哦，请再试一次", 401);
        }

        if (needsUpgrade) {
          const newSalt = toHex(crypto.getRandomValues(new Uint8Array(16)));
          const newHash = await pbkdf2Hex(password, newSalt);
          await env.DB.put(
            `user:${name}`,
            JSON.stringify({ ...user, salt: newSalt, hash: newHash, algo: PBKDF2_ALGO })
          );
        }

        return json(request, env, { token: await makeToken(secret, name), name });
      }

      // All endpoints below require a valid Bearer token
      const auth = request.headers.get("Authorization") || "";
      const tokenName = await verifyToken(secret, auth.replace(/^Bearer\s+/i, ""));
      if (!tokenName) {
        return fail(request, env, "登录已过期，请重新登录", 401);
      }

      // 3) GET /api/state — aggregated split-key + legacy state
      if (path === "/api/state" && request.method === "GET") {
        const state = await aggregateState(env, tokenName, currentYear);
        return json(request, env, state);
      }

      // 4) POST /api/star — light current user's own star (idempotent, split KV key)
      if (path === "/api/star" && request.method === "POST") {
        const starKey = `star:${currentYear}:${encodeURIComponent(tokenName)}`;
        const existing = safeParseJson(await env.DB.get(starKey));
        if (existing) {
          return json(request, env, { ok: true, alreadyLit: true, year: currentYear, star: existing });
        }

        // Check if already lit in legacy state:years or default template
        const stateSnap = await aggregateState(env, tokenName, currentYear);
        const already = stateSnap.years[currentYear] && stateSnap.years[currentYear].stars.find((s) => s.name === tokenName);
        if (already) {
          const promoted = { ...already, litMs: nowMs };
          await env.DB.put(starKey, JSON.stringify(promoted));
          return json(request, env, { ok: true, alreadyLit: true, year: currentYear, star: already });
        }

        const userObj = safeParseJson(await env.DB.get(`user:${tokenName}`));
        const draftNote = userObj && typeof userObj.note === "string" ? userObj.note.trim().slice(0, 140) : "";
        const star = {
          name: tokenName,
          note: draftNote || `在这个冬天点亮了属于我的那颗星光，圣诞快乐，平安喜乐！`,
          litAt: nowText,
          litMs: nowMs,
          color: pickStarColor(tokenName),
        };
        await env.DB.put(starKey, JSON.stringify(star));
        return json(request, env, {
          ok: true,
          alreadyLit: false,
          year: currentYear,
          star: { name: star.name, note: star.note, litAt: star.litAt, color: star.color },
        });
      }

      // 5) POST /api/star/note — update current user's own star note (persists even before lighting!)
      if (path === "/api/star/note" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const note = String(body.note || "").trim();
        if (!note || note.length > 140) {
          return fail(request, env, "寄语长度需在 1–140 字之间", 400);
        }

        const userKey = `user:${tokenName}`;
        const userObj = safeParseJson(await env.DB.get(userKey));
        if (userObj) {
          await env.DB.put(userKey, JSON.stringify({ ...userObj, note }));
        }

        const starKey = `star:${currentYear}:${encodeURIComponent(tokenName)}`;
        let star = safeParseJson(await env.DB.get(starKey));
        if (!star) {
          const stateSnap = await aggregateState(env, tokenName, currentYear);
          const legacyStar = stateSnap.years[currentYear] && stateSnap.years[currentYear].stars.find((s) => s.name === tokenName);
          if (legacyStar) star = { ...legacyStar, litMs: nowMs };
        }

        if (star) {
          star.note = note;
          await env.DB.put(starKey, JSON.stringify(star));
          return json(request, env, {
            ok: true,
            year: currentYear,
            note,
            starLit: true,
            star: { name: star.name, note: star.note, litAt: star.litAt, color: safeColor(star.color) },
          });
        }

        return json(request, env, { ok: true, year: currentYear, note, starLit: false, star: null });
      }

      // 5B) POST /api/star/spark — toggle sending a golden spark to a friend's star
      if (path === "/api/star/spark" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const yr = /^\d{4}$/.test(String(body.year || "")) ? String(body.year) : currentYear;
        const target = normalizeName(body.target || "");
        if (!target) return fail(request, env, "缺少目标星光名字", 400);

        const encTarget = encodeURIComponent(target);
        const encViewer = encodeURIComponent(tokenName);
        const sparkKey = `spark:${yr}:${encTarget}:${encViewer}`;
        const already = await env.DB.get(sparkKey);
        let sparked = false;
        if (already) {
          await env.DB.delete(sparkKey);
          sparked = false;
        } else {
          await env.DB.put(sparkKey, "1");
          sparked = true;
        }
        const allSparks = await listAllKeys(env.DB, `spark:${yr}:${encTarget}:`);
        const myPresent = allSparks.some((k) => k.name === sparkKey);
        let count = allSparks.length;
        if (sparked && !myPresent) count += 1;
        if (!sparked && myPresent) count = Math.max(0, count - 1);
        return json(request, env, { ok: true, year: yr, target, sparks: count, sparkedByMe: sparked });
      }

      // 5C) POST /api/star/bless — leave a short blessing / whisper on a friend's star
      if (path === "/api/star/bless" && request.method === "POST") {
        const okRate = await checkRateLimit(env.DB, `rl:bless:${encodeURIComponent(tokenName)}`, 12, 60);
        if (!okRate) return fail(request, env, "祝福发得太快啦，稍等片刻再送～", 429);
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const yr = /^\d{4}$/.test(String(body.year || "")) ? String(body.year) : currentYear;
        const target = normalizeName(body.target || "");
        const text = String(body.text || "").trim().replace(/[\r\n]+/g, " ").slice(0, 60);
        if (!target) return fail(request, env, "缺少目标星光名字", 400);
        if (!text) return fail(request, env, "写一句温暖的悄悄话再发送吧", 400);

        const id = `b_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
        const nowMs = Date.now();
        const nowText = formatCNTime(nowMs);
        const blessing = { id, from: tokenName, text, time: nowText, createdMs: nowMs };
        await env.DB.put(`bless:${yr}:${encodeURIComponent(target)}:${id}`, JSON.stringify(blessing));
        return json(request, env, {
          ok: true,
          year: yr,
          target,
          blessing: { id, from: tokenName, text, time: nowText },
        });
      }

      // 5D) POST /api/capsule — seal a server-time-locked letter to next winter
      if (path === "/api/capsule" && request.method === "POST") {
        const okRate = await checkRateLimit(env.DB, `rl:capsule:${encodeURIComponent(tokenName)}`, 6, 60);
        if (!okRate) return fail(request, env, "封存太频繁啦，稍等片刻～", 429);
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const title = String(body.title || `致 ${Number(currentYear) + 1} 年冬天的信`).trim().slice(0, 32);
        const text = String(body.text || "").trim().slice(0, 300);
        if (!text) return fail(request, env, "写点给明年冬天的心里话再封存吧", 400);

        const nowMs = Date.now();
        const unlockAtMs = Date.parse(`${Number(currentYear) + 1}-12-24T16:00:00Z`);
        const cap = {
          author: tokenName,
          title,
          text,
          createdAt: formatCNTime(nowMs),
          createdMs: nowMs,
          unlockAtMs,
        };
        await env.DB.put(`capsule:${currentYear}:${encodeURIComponent(tokenName)}`, JSON.stringify(cap));
        const daysLeft = Math.max(1, Math.ceil((unlockAtMs - nowMs) / 86400000));
        return json(request, env, {
          ok: true,
          year: currentYear,
          capsule: { author: cap.author, title: cap.title, createdAt: cap.createdAt, unlockAtMs, locked: true, daysLeft, text: "" },
        });
      }

      // 5E) POST /api/word — save user's single annual character for the year
      if (path === "/api/word" && request.method === "POST") {
        const okRate = await checkRateLimit(env.DB, `rl:word:${encodeURIComponent(tokenName)}`, 10, 60);
        if (!okRate) return fail(request, env, "提交太频繁啦，稍等片刻～", 429);
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const ch = Array.from(String(body.char || "").trim()).slice(0, 2).join("");
        const desc = String(body.desc || "").trim().replace(/[\r\n]+/g, " ").slice(0, 40);
        if (!ch) return fail(request, env, "请选择或输入一个代表你今年的字", 400);

        const nowMs = Date.now();
        const word = { author: tokenName, char: ch, desc, time: formatCNTime(nowMs), createdMs: nowMs };
        await env.DB.put(`word:${currentYear}:${encodeURIComponent(tokenName)}`, JSON.stringify(word));
        return json(request, env, {
          ok: true,
          year: currentYear,
          word: { author: word.author, char: word.char, desc: word.desc, time: word.time },
        });
      }

      // 5F) POST /api/secret — anyone can write a public/triggerable codeword egg for any friend
      if (path === "/api/secret" && request.method === "POST") {
        const okRate = await checkRateLimit(env.DB, `rl:secret:${encodeURIComponent(tokenName)}`, 12, 60);
        if (!okRate) return fail(request, env, "写暗语太快啦，稍等片刻～", 429);
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const target = normalizeName(body.target || "");
        const badge = String(body.badge || "").trim().replace(/[\r\n]+/g, " ").slice(0, 14);
        const text = String(body.text || "").trim().replace(/[\r\n]+/g, " ").slice(0, 140);
        if (!target) return fail(request, env, "请填写要送给哪位朋友", 400);
        if (!text) return fail(request, env, "请写下一句暗语或专属彩蛋内容", 400);

        const nowMs = Date.now();
        const id = `s_${nowMs}_${Math.random().toString(36).slice(2, 7)}`;
        const secret = {
          id,
          from: tokenName,
          target,
          badge: badge || "冬夜暗号",
          text,
          time: formatCNTime(nowMs),
          createdMs: nowMs,
        };
        await env.DB.put(`secret:${currentYear}:${id}`, JSON.stringify(secret));
        return json(request, env, { ok: true, year: currentYear, secret });
      }

      // 6) POST /api/wish — append a new public wish under independent KV key
      if (path === "/api/wish" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const text = String(body.text || "").trim();
        const tag = VALID_WISH_TAGS.has(body.tag) ? body.tag : "圣诞心愿";
        if (!text || text.length > 180) {
          return fail(request, env, "留言长度需在 1–180 字之间", 400);
        }

        const randSuffix = toHex(crypto.getRandomValues(new Uint8Array(3)));
        const id = `w_${nowMs}_${randSuffix}`;
        const wish = {
          id,
          author: tokenName,
          tag,
          text,
          time: nowText,
          createdMs: nowMs,
        };
        await env.DB.put(`wish:${currentYear}:${id}`, JSON.stringify(wish));
        return json(request, env, {
          ok: true,
          year: currentYear,
          wish: { id: wish.id, author: wish.author, tag: wish.tag, text: wish.text, time: wish.time, likes: 0, likedByMe: false },
        });
      }

      // 7) POST /api/wish/like — toggle current user's like on a wish (1 per person, zero conflicts)
      if (path === "/api/wish/like" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return fail(request, env, "请求格式不正确", 400);
        const yr = /^\d{4}$/.test(String(body.year || "")) ? String(body.year) : currentYear;
        const wishId = String(body.id || "").trim();
        if (!/^[a-zA-Z0-9_-]{2,64}$/.test(wishId)) {
          return fail(request, env, "无效的留言 ID", 400);
        }

        const likeKey = `like:${yr}:${wishId}:${encodeURIComponent(tokenName)}`;
        const already = await env.DB.get(likeKey);
        let liked = false;
        if (already) {
          await env.DB.delete(likeKey);
          liked = false;
        } else {
          await env.DB.put(likeKey, "1");
          liked = true;
        }

        const [likeKeys, legacyRaw] = await Promise.all([
          listAllKeys(env.DB, `like:${yr}:${wishId}:`),
          env.DB.get("state:years"),
        ]);
        let baseLikes = 0;
        const tpl = defaultYearTemplate(yr);
        const tplWish = tpl.wishes.find((w) => w.id === wishId);
        if (tplWish) baseLikes = Number(tplWish.likes) || 0;
        const legacyYears = safeParseJson(legacyRaw);
        if (legacyYears && legacyYears[yr] && Array.isArray(legacyYears[yr].wishes)) {
          const lw = legacyYears[yr].wishes.find((w) => w && w.id === wishId);
          if (lw) baseLikes = Math.max(0, Math.floor(Number(lw.likes) || 0));
        }
        const myKeyPresent = likeKeys.some((k) => k.name === likeKey);
        let splitCount = likeKeys.length;
        if (liked && !myKeyPresent) splitCount += 1;
        if (!liked && myKeyPresent) splitCount = Math.max(0, splitCount - 1);

        return json(request, env, { ok: true, year: yr, id: wishId, liked, likes: baseLikes + splitCount });
      }

      return fail(request, env, "接口不存在", 404);
    } catch (err) {
      return fail(request, env, "服务器开了个小差，请稍后再试", 500);
    }
  },
};
