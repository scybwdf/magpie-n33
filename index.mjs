// N33 AI (https://n33.ai) as a magpie / OpenCode provider plugin.
//
// n33.ai is a consumer chat product: it has no OpenAI-compatible /v1 API and no
// API-key page. What it does offer is a better-auth guest session:
//
//   POST /api/auth/sign-in/anonymous  -> { token, user }   (30-day bearer token)
//   POST /api/chat/stream             -> multipart in, `data: {...}` SSE out
//
// This plugin signs in automatically, registers the free (and account Pro)
// models N33 serves, and translates OpenAI Chat Completions requests from
// magpie's gateway into N33's multipart chat stream and back.
//
// N33's chat endpoint takes one user turn plus history, with no system role
// and no tool/function API; attachments (images, PDFs, text files) go through
// a staged upload flow and the `attachments` form field. The plugin folds
// system prompts into the user turn and emulates OpenAI tool calls with a
// prompted `tool_call` block that is parsed back into `tool_calls`.

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createDecipheriv, createHash, pbkdf2Sync, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

export const ID = "n33";
const BASE = "https://n33.ai";
const SDK = "@ai-sdk/openai-compatible";
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36";
const REQUEST_TIMEOUT = 120_000;
const MAX_CONCURRENCY = 3;
// N33 serves one answer at a time per session; a second request arriving while
// the first is still streaming gets HTTP 200 with a declined notice instead.
const BUSY_RE = /previous answer is still being written/i;
const BUSY_RETRY = [300, 700, 1200, 2000, 3000, 4000, 5000];
const REFRESH_LEAD = 24 * 60 * 60 * 1000; // renew a 30-day session a day early
const FREE_ONLY = "free_only";
// magpie's plugin host keeps the previous model list when a listing fails and
// these symbols are present, so an account isn't downgraded to the free list.
const FELL_BACK = Symbol.for("magpie.fellBack");
const FELL_BACK_WHY = Symbol.for("magpie.fellBackWhy");

// Localized text for magpie's UI (OpenCode shows the English).
const WORDS = {
  browser: {
    en: "N33 AI account (browser, automatic)",
    zh: "N33 AI 账号登录（浏览器，自动完成）",
    "zh-TW": "N33 AI 帳號登入（瀏覽器，自動完成）",
    ja: "N33 AI アカウント（ブラウザ・自動）",
    de: "N33 AI Konto (Browser, automatisch)",
  },
  guest: {
    en: "N33 AI free guest session (automatic, no account)",
    zh: "N33 AI 免费匿名会话（自动获取，无需账号）",
    "zh-TW": "N33 AI 免費匿名工作階段（自動取得，無需帳號）",
    ja: "N33 AI 無料ゲストセッション（自動・アカウント不要）",
    de: "N33 AI kostenlose Gastsitzung (automatisch, kein Konto)",
  },
  token: {
    en: "Use an existing N33 bearer token (optional)",
    zh: "使用已有 N33 会话 Token（可选，登录 n33.ai 后获取）",
    "zh-TW": "使用既有 N33 工作階段 Token（選用）",
    ja: "既存の N33 Bearer トークンを使う（任意）",
    de: "Vorhandenen N33 Bearer-Token verwenden (optional)",
  },
  remote: {
    en: "N33 AI remote sign-in (for servers / Docker)",
    zh: "N33 AI 远程登录（服务器 / Docker 适用）",
    "zh-TW": "N33 AI 遠端登入（伺服器 / Docker 適用）",
    ja: "N33 AI リモートサインイン（サーバー / Docker 向け）",
    de: "N33 AI Remote-Anmeldung (für Server / Docker)",
  },
  freeOnly: {
    label: "Free models only",
    description:
      "Lists only N33's 3 free models and turns away requests for Pro models here, so no account energy is spent. Use with 'Web search' off if you also want to avoid search usage.",
    confirm:
      "Pro models spend your N33 account's energy, and this switch blocks them without asking each time. Turn it on to stay on free models only.",
  },
  freeOnlyL10n: {
    labels: {
      zh: "仅免费模型",
      "zh-TW": "僅免費模型",
      ja: "無料モデルのみ",
      de: "Nur kostenlose Modelle",
    },
    descriptions: {
      zh: "只列出 N33 的 3 个免费模型，Pro 模型的请求在这里就被拒绝、不会发出，因此不消耗账号能量（本次改动后模型列表也会随之减少）。",
      "zh-TW": "只列出 N33 的 3 個免費模型，Pro 模型的請求在這裡就被拒絕、不會送出，因此不消耗帳號能量。",
      ja: "N33 の無料モデル 3 つだけを表示し、Pro モデルへのリクエストは送信せずここで断るため、アカウントのエネルギーを消費しません。",
      de: "Listet nur N33s 3 kostenlose Modelle und lehnt Anfragen an Pro-Modelle hier ab, sodass keine Konto-Energie verbraucht wird.",
    },
    confirms: {
      zh: "Pro 模型会消耗 N33 账号能量；开启此开关后这些请求会被直接拒绝，不再逐次询问。",
      "zh-TW": "Pro 模型會消耗 N33 帳號能量；開啟此開關後這些請求會被直接拒絕，不再逐次詢問。",
      ja: "Pro モデルは N33 アカウントのエネルギーを消費します。このスイッチをオンにすると、そのようなリクエストは都度確認なしで拒否されます。",
      de: "Pro-Modelle verbrauchen Energie deines N33-Kontos. Mit diesem Schalter werden solche Anfragen ohne Rückfrage abgelehnt.",
    },
  },
  importFrom:
    "Choose a JSON file of N33 session tokens, or paste it: a single token/cookie string or a list of them (also accepts { access }, { token }, { key } objects). Each is checked with n33.ai before it is added.",
  importFroms: {
    zh: "选择 N33 会话 Token 的 JSON 文件，或直接粘贴：单个 token/Cookie 字符串或数组（也支持 { access }、{ token }、{ key } 对象）。每个都会在添加前用 n33.ai 校验。",
    "zh-TW": "選擇 N33 工作階段 Token 的 JSON 檔，或直接貼上：單一字串或陣列（也支援 { access }、{ token }、{ key } 物件），每個都會先向 n33.ai 驗證。",
    ja: "N33 セッショントークンの JSON ファイルを選ぶか貼り付けてください。単一の文字列または配列（{ access } / { token } / { key } オブジェクト可）。各トークンは追加前に n33.ai で検証されます。",
    de: "Wähle eine JSON-Datei mit N33-Sitzungstokens oder füge sie ein: ein einzelner String oder eine Liste (auch { access }, { token }, { key }). Jeder Token wird vor dem Hinzufügen bei n33.ai geprüft.",
  },
};
const L = (entry, lang = "en") => (typeof entry === "string" ? entry : entry?.[lang] || entry?.en || "");

// Free models: guest and account sessions both reach them at no energy cost.
// N33 serves images to every family (Claude/Grok also read PDFs).
const MODELS = [
  { id: "n33-chat", name: "Claude Haiku 4.5 (N33 Free)", context: 128_000, output: 8_192, pdf: true },
  { id: "n33-gpt", name: "GPT-5.6 Luna (N33 Free)", context: 128_000, output: 8_192, pdf: false },
  { id: "n33-grok", name: "Grok 4.5 (N33 Free)", context: 128_000, output: 8_192, pdf: true },
];
// Pro models: only a signed-in account reaches these; each reply spends the
// account's energy balance (amounts measured on 2026-12-23 with short prompts).
const PRO_MODELS = [
  { id: "n33-claude-sonnet", name: "Claude Sonnet 5 (账号 · 约 2 能量/条)", energy: 2, context: 128_000, output: 8_192, pdf: true },
  { id: "n33-claude-opus", name: "Claude Opus 5 (账号 · 约 5 能量/条)", energy: 5, context: 128_000, output: 8_192, pdf: true },
  { id: "n33-gpt-terra", name: "GPT-5.6 Terra (账号 · 约 2 能量/条)", energy: 2, context: 128_000, output: 8_192, pdf: false },
  { id: "n33-gpt-sol", name: "GPT-5.6 Sol (账号 · 约 6 能量/条)", energy: 6, context: 128_000, output: 8_192, pdf: false },
  { id: "n33-gpt-astra", name: "GPT-6 (账号 · 约 10 能量/条)", energy: 10, context: 128_000, output: 8_192, pdf: false },
  { id: "n33-grok-4-6", name: "Grok 4.6 (账号 · 约 2 能量/条)", energy: 2, context: 128_000, output: 8_192, pdf: true },
  { id: "n33-grok-4-7", name: "Grok 4.7 (账号 · 约 10 能量/条)", energy: 10, context: 128_000, output: 8_192, pdf: true },
];
const ALL_MODELS = [...MODELS, ...PRO_MODELS];
const DEFAULT_MODEL = "n33-chat";
const MODEL_IDS = new Set(ALL_MODELS.map((m) => m.id));
// N33 caps only the current `message.content` at 2,000 chars for anonymous
// guest sessions and 6,000 for signed-in accounts; `history` is not counted.
const GUEST_CHAR_LIMIT = 2000;
const GUEST_SAFE = 1900;

const configModel = (m) => ({
  name: m.name,
  limit: { context: m.context, output: m.output },
  // Tool calls are emulated in the plugin (N33 has no native tool API).
  tool_call: true,
  attachment: true,
  modalities: { input: ["text", "image"], output: ["text"] },
  cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
});

const runtimeModel = (m) => ({
  id: m.id,
  providerID: ID,
  name: m.name,
  api: { id: m.id, url: BASE, npm: SDK },
  status: "active",
  headers: {},
  options: {},
  cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
  limit: { context: m.context, output: m.output },
  tool_call: true,
  attachment: true,
  capabilities: {
    temperature: true,
    reasoning: false,
    attachment: true,
    toolcall: true,
    input: { text: true, image: true, audio: false, video: false, pdf: !!m.pdf },
    output: { text: true, image: false, audio: false, video: false, pdf: false },
    interleaved: false,
  },
});

const commonHeaders = () => ({
  "User-Agent": UA,
  Origin: BASE,
  Referer: `${BASE}/chat`,
});

/** Mint a fresh 30-day anonymous session token. */
export async function mintGuestToken(signal) {
  const res = await fetch(`${BASE}/api/auth/sign-in/anonymous`, {
    method: "POST",
    headers: { ...commonHeaders(), "Content-Type": "application/json" },
    body: "{}",
    signal,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`N33 sign-in failed (HTTP ${res.status}): ${text.slice(0, 160)}`);
  }
  const data = await res.json();
  if (!data?.token || typeof data.token !== "string") {
    throw new Error("N33 sign-in returned no token");
  }
  return data.token;
}

/** Check a user-supplied bearer token against N33 and return `/api/v1/me`. */
async function inspectToken(token, signal) {
  const res = await fetch(`${BASE}/api/v1/me`, {
    headers: { ...commonHeaders(), Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal,
  });
  if (!res.ok) throw Object.assign(new Error(`N33 rejected this token (HTTP ${res.status})`), { status: res.status });
  return res.json();
}

async function verifyToken(token, signal) {
  await inspectToken(token, signal);
}

// `/api/v1/me` is asked on model listing and usage too, so remember answers
// for a few minutes per token.
const meCache = new Map();
async function accountOf(token, signal) {
  const hit = meCache.get(token);
  if (hit && Date.now() - hit.at < 5 * 60_000) return hit.me;
  const me = await inspectToken(token, signal);
  meCache.set(token, { at: Date.now(), me });
  return me;
}

/** Session expiry (ms since epoch) from better-auth, or 0 when unknown. */
async function sessionExpires(token) {
  try {
    const res = await fetch(`${BASE}/api/auth/get-session`, {
      headers: { ...commonHeaders(), Authorization: `Bearer ${token}`, Accept: "application/json" },
    });
    if (!res.ok) return 0;
    const data = await res.json();
    const at = Date.parse(data?.session?.expiresAt ?? "");
    return Number.isFinite(at) ? at : 0;
  } catch {
    return 0;
  }
}

/** Normalize a pasted token / signed cookie / "Bearer xxx" into a bearer token. */
function cleanToken(value) {
  let s = String(value ?? "").trim();
  s = s.replace(/^Bearer\s+/i, "").trim();
  // `better-auth` sets `<32-char token>.<hmac>` in its session cookie; both
  // forms work as Bearer, the bare token is what /sign-in/* returns.
  const m = s.match(/(?:^|[;\s])__Secure-n33\.session_token=([^;\s]+)/i) || s.match(/^([A-Za-z0-9]{32})(?:\.[^;\s]+)?$/);
  if (m) s = m[1];
  const bare = s.match(/^([A-Za-z0-9]{32})\.[^;\s]+$/);
  if (bare) s = bare[1];
  s = s.split(";")[0].trim();
  return s;
}

/** Sign in with email + password via better-auth; returns the bearer token. */
async function signInEmail(email, password, signal) {
  const res = await fetch(`${BASE}/api/auth/sign-in/email`, {
    method: "POST",
    headers: { ...commonHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
    signal,
  });
  const text = await res.text().catch(() => "");
  let data = {};
  try {
    data = JSON.parse(text);
  } catch {
    /* keep text */
  }
  if (!res.ok) throw new Error(data?.message || `N33 email sign-in failed (HTTP ${res.status})`);
  const cookie = res.headers.get("set-cookie") || "";
  const token = data?.token || cleanToken(cookie.match(/__Secure-n33\.session_token=([^;]+)/i)?.[1] || "");
  if (!token) throw new Error("N33 signed in but returned no session token");
  return token;
}

// --- Local browser session pickup -------------------------------------------
// n33.ai keeps its session in an HttpOnly better-auth cookie, so a browser
// sign-in cannot hand a token back the way an OAuth redirect would. Instead we
// read that one cookie (`__Secure-n33.session_token` for n33.ai only) from the
// Chromium-family cookie stores on this machine, using each browser's own
// "Safe Storage" key to decrypt it, and take the `<token>` part of the signed
// cookie value. Nothing else in the cookie store is ever read or returned.

const BROWSERS = [
  { id: "chrome", app: "Google Chrome", mac: "Google/Chrome", win: "Google/Chrome/User Data", linux: "google-chrome",
    service: "Chrome Safe Storage", account: "Chrome" },
  { id: "edge", app: "Microsoft Edge", mac: "Microsoft/Edge", win: "Microsoft/Edge/User Data", linux: "microsoft-edge",
    service: "Microsoft Edge Safe Storage", account: "Microsoft Edge" },
  { id: "brave", app: "Brave Browser", mac: "BraveSoftware/Brave-Browser", win: "BraveSoftware/Brave-Browser/User Data",
    linux: "BraveSoftware/Brave-Browser", service: "Brave Safe Storage", account: "Brave" },
  { id: "chromium", app: "Chromium", mac: "Chromium", win: "Chromium/User Data", linux: "chromium",
    service: "Chromium Safe Storage", account: "Chromium" },
];
const COOKIE_NAME = "__Secure-n33.session_token";
const keyCache = new Map();
const keyMiss = new Set();

const browserBase = (browser) => {
  if (process.platform === "darwin") return join(homedir(), "Library", "Application Support", browser.mac);
  if (process.platform === "win32") return join(process.env.LOCALAPPDATA || join(homedir(), "AppData", "Local"), browser.win);
  if (process.platform === "linux") return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), browser.linux);
  return null;
};

function safeStorageKey(browser) {
  if (keyCache.has(browser.id)) return keyCache.get(browser.id);
  if (keyMiss.has(browser.id)) return null;
  try {
    let key = null;
    if (process.platform === "darwin") {
      const out = execFileSync("security", ["find-generic-password", "-w", "-s", browser.service, "-a", browser.account], {
        timeout: 20_000, stdio: ["ignore", "pipe", "ignore"],
      });
      key = out.toString().trim();
    } else if (process.platform === "win32") {
      const state = JSON.parse(readFileSync(join(browserBase(browser), "Local State"), "utf8"));
      const enc = state?.os_crypt?.encrypted_key || "";
      if (enc.startsWith("DPAPI")) {
        const b64 = Buffer.from(enc.slice(5), "base64").toString("base64");
        const cmd = `Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String('${b64}'), $null, 'CurrentUser'))`;
        const out = execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", cmd], {
          timeout: 20_000, stdio: ["ignore", "pipe", "ignore"],
        });
        key = Buffer.from(out.toString().trim(), "base64").toString("utf8");
      }
    } else if (process.platform === "linux") {
      key = "peanuts"; // Chromium's fixed v10 key on Linux
    }
    if (key) {
      keyCache.set(browser.id, key);
      return key;
    }
  } catch {
    /* no key, no browser, or the user declined the keychain prompt */
  }
  keyMiss.add(browser.id);
  return null;
}

/** Query only the n33 session cookie rows from a copied cookie DB. */
function chromeCookieRows(dbPath) {
  const dir = mkdtempSync(join(tmpdir(), "n33-cookies-"));
  try {
    const copy = join(dir, "Cookies");
    copyFileSync(dbPath, copy);
    for (const ext of ["-wal", "-shm"]) if (existsSync(dbPath + ext)) copyFileSync(dbPath + ext, copy + ext);
    const sql = `select host_key, hex(encrypted_value) from cookies where name='${COOKIE_NAME}' and host_key in ('n33.ai','.n33.ai')`;
    const out = execFileSync("sqlite3", ["-readonly", copy, sql], { timeout: 5000, stdio: ["ignore", "pipe", "ignore"] });
    return out
      .toString()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const at = line.indexOf("|");
        return at < 0 ? null : { host: line.slice(0, at), hex: line.slice(at + 1) };
      })
      .filter(Boolean);
  } catch {
    return [];
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Decrypt one `v10` / `v20` Chromium cookie value and return its session token. */
function decryptCookie(hex, key, host) {
  try {
    const enc = Buffer.from(hex, "hex");
    const prefix = enc.subarray(0, 3).toString();
    const linux = process.platform === "linux";
    const rounds = linux ? 1 : process.platform === "win32" && prefix === "v20" ? 1 : 1003;
    let body;
    if (prefix === "v10") {
      const dk = pbkdf2Sync(key, "saltysalt", rounds, 16, "sha1");
      const d = createDecipheriv("aes-128-cbc", dk, Buffer.alloc(16, 0x20));
      d.setAutoPadding(false);
      const raw = Buffer.concat([d.update(enc.subarray(3)), d.final()]);
      const pad = raw[raw.length - 1];
      if (pad < 1 || pad > 16) return null;
      body = raw.subarray(0, raw.length - pad);
    } else if (prefix === "v20") {
      const dk = pbkdf2Sync(key, "saltysalt", rounds, 32, "sha1");
      const d = createDecipheriv("aes-256-gcm", dk, enc.subarray(3, 15));
      d.setAuthTag(enc.subarray(-16));
      body = Buffer.concat([d.update(enc.subarray(15, -16)), d.final()]);
    } else return null;
    // Chrome 130+ (cookie DB meta version 24) prefixes sha256(host_key).
    const hostHash = createHash("sha256").update(host).digest();
    if (body.length > 32 && body.subarray(0, 32).equals(hostHash)) body = body.subarray(32);
    const token = body.toString("utf8").split(".")[0];
    return /^[A-Za-z0-9_-]{16,64}$/.test(token) ? token : null;
  } catch {
    return null;
  }
}

/** `{ token, browser, profile }` for every n33 session cookie found locally. */
function browserCookieTokens() {
  const found = [];
  for (const browser of BROWSERS) {
    const base = browserBase(browser);
    if (!base || !existsSync(base)) continue;
    const key = safeStorageKey(browser);
    if (!key) continue;
    let profiles = [];
    try {
      profiles = readdirSync(base, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name);
    } catch {
      continue;
    }
    for (const profile of profiles) {
      const db = join(base, profile, "Cookies");
      if (!existsSync(db)) continue;
      for (const row of chromeCookieRows(db)) {
        const token = decryptCookie(row.hex, key, row.host);
        if (token) found.push({ token, browser: browser.app, profile });
      }
    }
  }
  return found;
}

/** Chromium-family browser available to open the n33.ai sign-in page in. */
function preferredBrowser() {
  return BROWSERS.find((b) => {
    const base = browserBase(b);
    return base && existsSync(base);
  }) || null;
}

/** Launch n33.ai in the user's Chromium browser on the current OS. */
function openBrowser(target) {
  const browser = preferredBrowser();
  try {
    if (process.platform === "darwin" && browser) {
      execFileSync("open", ["-a", browser.app, target], { timeout: 8000, stdio: "ignore" });
      return browser.app;
    }
    if (process.platform === "win32") {
      execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", `Start-Process '${target}'`], {
        timeout: 8000, stdio: "ignore",
      });
      return browser?.app || "default browser";
    }
    if (process.platform === "linux") {
      execFileSync("xdg-open", [target], { timeout: 8000, stdio: "ignore" });
      return browser?.app || "default browser";
    }
  } catch {
    /* fall through to window.open in the page */
  }
  return null;
}

const FALLBACK_CSS = `
details{border:1px solid #d0d7de;border-radius:10px;padding:12px 20px;margin:0 0 16px}
details summary{cursor:pointer;color:#57606a;font-size:14px}
details section{border:0;padding:12px 0 0;margin:0}
`;

const loginPage = (state) => `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 N33 AI · magpie</title>
<style>
body{font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:560px;margin:48px auto;padding:0 24px;color:#1f2328;background:#fff}
h1{font-size:22px;margin:0 0 8px}p.sub{color:#57606a;margin:0 0 24px}
section{border:1px solid #d0d7de;border-radius:10px;padding:18px 20px;margin:0 0 16px}${FALLBACK_CSS}
h2{font-size:16px;margin:0 0 10px}label{display:block;font-size:13px;color:#57606a;margin:10px 0 4px}
input{width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #d0d7de;border-radius:6px;font:inherit}
button{margin-top:14px;padding:9px 16px;border:0;border-radius:6px;background:#0969da;color:#fff;font:inherit;cursor:pointer}
button:hover{background:#0550ae}button.ghost{background:#f6f8fa;color:#1f2328;border:1px solid #d0d7de}
.hint{font-size:13px;color:#57606a}.err{color:#cf222e;font-size:13px}.ok{color:#1a7f37;font-size:14px;font-weight:600}
.status{font-size:14px;color:#57606a;margin:12px 0 0}
code{background:#f6f8fa;padding:1px 5px;border-radius:4px;font-size:12px}a{color:#0969da}
</style></head><body>
<h1>登录 N33 AI 账号</h1>
<p class="sub">登录成功后 magpie 会保存会话令牌（不保存密码），可以直接关掉这个页面。</p>
<section>
<h2>用浏览器登录（推荐，自动完成）</h2>
<p class="hint">点下面按钮会在本机已安装的 Chrome / Edge / Brave 里打开 n33.ai，用 Google 账号点一下登录即可。本页会自动识别登录状态并连接 magpie，不需要复制任何东西；如果你已经在该浏览器登录过 n33.ai，打开本页就会直接完成。</p>
<button id="open-btn">打开 n33.ai 登录</button>
<button id="detect-btn" class="ghost">我已登录，重新检测</button>
<p class="status" id="status">正在检测本机浏览器里的 N33 登录…</p>
</section>
<p class="ok" id="done" hidden></p>
<details>
<summary>其它登录方式（邮箱密码 / 粘贴 Token）</summary>
<section>
<h2>方式二：邮箱 + 密码</h2>
<form id="pw"><label>邮箱</label><input name="email" type="email" required autocomplete="email">
<label>密码</label><input name="password" type="password" required autocomplete="current-password">
<button type="submit">登录并连接 magpie</button></form>
<p class="err" id="pw-err"></p>
<h2 style="margin-top:18px">方式三：粘贴会话令牌</h2>
<p class="hint">在 n33.ai 登录后，从开发者工具 → Application → Cookies 复制 <code>__Secure-n33.session_token</code> 的值粘贴到下面。</p>
<form id="tk"><label>会话令牌或 Cookie 值</label><input name="token" type="text" required placeholder="<32 位 token> 或 <token>.<签名>">
<button type="submit">连接 magpie</button></form>
<p class="err" id="tk-err"></p>
</section>
</details>
<script>
const STATE = ${JSON.stringify(state)};
const $ = (id) => document.getElementById(id);
const post = async (path, body) => {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ state: STATE, ...body }) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || "请求失败 (HTTP " + r.status + ")");
  return d;
};
let finished = false;
const showDone = (text) => {
  finished = true;
  $("status").textContent = "";
  $("done").textContent = text || "✓ 已连接到 magpie，可以关闭本页。";
  $("done").hidden = false;
};
$("open-btn").onclick = async () => {
  $("status").textContent = "正在打开浏览器…";
  try {
    const r = await post("/open", {});
    if (r.openUrl && !r.browser) window.open(r.openUrl, "_blank");
    $("status").textContent = r.browser
      ? "已在 " + r.browser + " 打开 n33.ai，请用 Google 账号登录，完成后本页会自动更新…"
      : "已打开 n33.ai，请登录，完成后本页会自动更新…";
  } catch (err) { $("status").textContent = err.message; }
};
$("detect-btn").onclick = async () => {
  $("status").textContent = "正在检测已登录的浏览器…";
  try {
    const r = await post("/detect", {});
    if (!r.ok) $("status").textContent = "还没有检测到登录，请先在浏览器里完成 n33.ai 登录。";
  } catch (err) { $("status").textContent = err.message; }
};
$("pw").onsubmit = async (e) => {
  e.preventDefault(); const el = $("pw-err"); el.textContent = "";
  try { await post("/signin", { email: e.target.email.value, password: e.target.password.value });
    e.target.password.value = ""; showDone(); }
  catch (err) { el.textContent = err.message; }
};
$("tk").onsubmit = async (e) => {
  e.preventDefault(); const el = $("tk-err"); el.textContent = "";
  try { await post("/token", { token: e.target.token.value });
    e.target.token.value = ""; showDone(); }
  catch (err) { el.textContent = err.message; }
};
setInterval(async () => {
  if (finished) return;
  try {
    const r = await (await fetch("/status", { cache: "no-store" })).json();
    if (!r.done) return;
    if (r.error) $("status").textContent = r.error;
    else showDone("✓ 已连接 " + (r.account || "N33 账号") + "，可以关闭本页。");
  } catch {}
}, 1200);
</script></body></html>`;

/**
 * Browser sign-in in magpie's local-callback style (as Kiro and WorkBuddy do).
 * Opens a local page with email+password sign-in and a token paste fallback;
 * the password never leaves this process except on its way to n33.ai.
 */
async function browserSignIn() {
  const server = createServer();
  let port = 0;
  for (const candidate of [3129, 4650, 6589, 0]) {
    const ok = await new Promise((resolve) => {
      server.once("error", () => resolve(false));
      server.listen(candidate, "127.0.0.1", () => resolve(true));
    });
    if (ok) {
      port = server.address().port;
      break;
    }
  }
  if (!port) throw new Error("N33 sign-in could not open a local callback port");

  const state = randomBytes(18).toString("base64url");
  let settle, timer, pollTimer, outcome = null, done = false;
  const result = new Promise((r) => (settle = r));
  const finish = (r) => {
    if (done) return;
    done = true;
    outcome = r;
    clearTimeout(timer);
    clearInterval(pollTimer);
    settle(r);
    setTimeout(() => server.close(), 10_000).unref?.();
  };
  timer = setTimeout(() => finish({ type: "failed", error: "N33 sign-in timed out" }), 10 * 60 * 1000);

  const reply = (res, status, obj) => {
    const text = JSON.stringify(obj);
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", Connection: "close" });
    res.end(text);
  };
  const accepted = async (token) => {
    let session;
    try {
      session = await accountSession(token);
    } catch (e) {
      if (String(e?.message || e).includes("guest")) {
        throw new Error("这是匿名访客会话；请用 N33 账号登录，或选择「免费匿名会话」方式");
      }
      throw e;
    }
    finish(session);
    return { ok: true };
  };

  // Poll the local browser cookie stores until an account (non-guest) n33
  // session appears, so signing in inside Chrome/Edge/Brave needs no copying.
  const checked = new Map();
  const findBrowserSession = async () => {
    for (const c of browserCookieTokens()) {
      if (done) return null;
      let verdict = checked.get(c.token);
      if (!verdict) {
        verdict = await inspectToken(c.token)
          .then((me) => ({ ok: me?.user?.type !== "guest", me }))
          .catch(() => ({ ok: false }));
        checked.set(c.token, verdict);
      }
      if (verdict.ok) return { token: c.token, me: verdict.me, browser: c.browser };
    }
    return null;
  };

  server.on("request", async (req, res) => {
    const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", Connection: "close" });
      return res.end(loginPage(state));
    }
    if (req.method === "GET" && url.pathname === "/status") {
      const payload = !outcome
        ? { done: false }
        : outcome.type === "success"
          ? { done: true, account: outcome.accountId || outcome.email || "" }
          : { done: true, error: outcome.error || "登录未完成" };
      return reply(res, 200, payload);
    }
    if (req.method !== "POST" || !["/signin", "/token", "/open", "/detect"].includes(url.pathname)) {
      return reply(res, 404, { error: "not found" });
    }
    let body = {};
    try {
      body = JSON.parse(await new Promise((resolve, reject) => {
        let raw = "";
        req.on("data", (c) => (raw += c));
        req.on("end", () => resolve(raw || "{}"));
        req.on("error", reject);
      }));
    } catch {
      return reply(res, 400, { error: "invalid JSON" });
    }
    if (body.state !== state) return reply(res, 404, { error: "this sign-in is over or not from this page" });
    if (done) return reply(res, 409, { error: "this sign-in is already finished" });

    if (url.pathname === "/open") {
      const target = `${BASE}/chat`;
      const browser = openBrowser(target);
      return browser
        ? reply(res, 200, { ok: true, browser })
        : reply(res, 200, { ok: false, openUrl: target });
    }
    if (url.pathname === "/detect") {
      try {
        const found = await findBrowserSession();
        if (found) {
          await accepted(found.token);
          return reply(res, 200, { ok: true, account: found.me?.user?.email || "" });
        }
        return reply(res, 200, { ok: false });
      } catch (e) {
        return reply(res, 400, { error: e?.message || String(e) });
      }
    }
    try {
      let token;
      if (url.pathname === "/signin") {
        token = await signInEmail(String(body.email || "").trim(), String(body.password || ""));
      } else {
        token = cleanToken(body.token);
        if (!token) throw new Error("粘贴的会话令牌为空");
      }
      await accepted(token);
      return reply(res, 200, { ok: true });
    } catch (e) {
      return reply(res, 400, { error: e?.message || String(e) });
    }
  });

  let polling = false;
  const pollOnce = async () => {
    if (done || polling) return;
    polling = true;
    try {
      const found = await findBrowserSession();
      if (found && !done) await accepted(found.token);
    } catch {
      /* keep waiting */
    } finally {
      polling = false;
    }
  };
  pollTimer = setInterval(pollOnce, 1500);
  pollTimer.unref?.();
  pollOnce();

  return {
    url: `http://127.0.0.1:${port}/`,
    instructions:
      "在打开的页面点「打开 n33.ai 登录」，在浏览器里用 Google 账号登录后会自动完成，无需复制粘贴；若登录已完成，页面打开时会自动识别。若 magpie 运行在服务器或 Docker 上、电脑打不开这个 127.0.0.1 页面，请改用「N33 AI 远程登录（服务器 / Docker 适用）」方式。",
    method: "auto",
    callback: () => result,
  };
}

/**
 * Server / Docker sign-in in magpie's `method: "code"` style (as
 * magpie-aws-quick's "Copy sign-in link" does): no local callback page is
 * needed. The user signs in to n33.ai in their own browser and pastes either
 * the session token (from the __Secure-n33.session_token cookie) or
 * `email:password`, which this process exchanges for a token with n33.ai.
 * The password is never saved.
 */
function remoteSignIn() {
  return {
    url: `${BASE}/chat`,
    method: "code",
    opened: true,
    instructions:
      "magpie 在服务器或 Docker 上时打不开 127.0.0.1 登录页：请在你自己电脑的浏览器打开上面的 n33.ai 链接登录，然后在开发者工具 → Application → Cookies 复制 __Secure-n33.session_token 的 32 位 token（整个 <token>.<签名> 或 Cookie 行也可以），粘贴到下面；也可以直接粘贴「邮箱:密码」，由插件向 n33.ai 换取会话令牌。密码只用于登录请求，不会保存。",
    async callback(code) {
      const text = String(code ?? "").trim();
      if (!text) throw new Error("请粘贴 N33 会话令牌，或「邮箱:密码」");
      const sep = text.indexOf(":");
      if (sep > 0 && text.includes("@") && !/^https?:\/\//i.test(text)) {
        const email = text.slice(0, sep).trim();
        const password = text.slice(sep + 1).trim();
        if (!password) throw new Error("密码为空，请按「邮箱:密码」格式粘贴");
        const token = await signInEmail(email, password);
        return await accountSession(token);
      }
      const token = cleanToken(text);
      if (!/^[A-Za-z0-9]{32}$/.test(token)) {
        throw new Error("粘贴的内容不是有效的 N33 会话令牌；请复制 __Secure-n33.session_token，或按「邮箱:密码」格式粘贴");
      }
      return await accountSession(token);
    },
  };
}

function tokenOf(auth) {
  if (!auth) return undefined;
  if ((auth.type === "api" || auth.type === "success") && typeof auth.key === "string") return auth.key;
  if (auth.type === "oauth" && typeof auth.access === "string") return auth.access;
  return undefined;
}

/** Read a magpie provider switch (constructor `magpie` or per-request object). */
function optionOf(source, key) {
  try {
    return typeof source?.option === "function" ? source.option(ID, key) : undefined;
  } catch {
    return undefined;
  }
}

/** Whether the client asked the provider to search the web for this turn. */
function wantsSearch(body, headers) {
  if (body?.web_search === true || body?.webSearch === true || body?.search === true) return true;
  const tools = Array.isArray(body?.tools) ? body.tools : [];
  if (tools.some((t) => typeof t?.type === "string" && t.type.startsWith("web_search"))) return true;
  const flag = headers?.get?.("x-magpie-websearch") || headers?.get?.("x-magpie-search");
  return flag === "true" || flag === "1";
}

/** N33's energy board: balance, daily allowance, reset time and debit ledger. */
async function energyBoard(token, signal) {
  const res = await fetch(`${BASE}/api/v1/energy`, {
    headers: { ...commonHeaders(), Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal,
  });
  if (!res.ok) throw new Error(`N33 energy read failed (HTTP ${res.status})`);
  return (await res.json())?.board;
}

/** N33's earning state: whether today's daily bonus is ready to claim. */
async function energyAvailability(token, signal) {
  const res = await fetch(`${BASE}/api/v1/energy/availability`, {
    headers: { ...commonHeaders(), Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal,
  });
  if (!res.ok) throw new Error(`N33 energy availability failed (HTTP ${res.status})`);
  return (await res.json())?.availability;
}

/** Claim an energy reward the way n33.ai's "Your daily +10 energy is ready" banner does. */
async function claimEnergy(token, kind, signal) {
  const res = await fetch(`${BASE}/api/v1/energy/claims`, {
    method: "POST",
    headers: {
      ...commonHeaders(),
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      "Content-Type": "application/json",
      "idempotency-key": randomUUID(),
    },
    body: JSON.stringify({ kind }),
    signal,
  });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const e = new Error(data?.error?.message || `N33 energy claim failed (HTTP ${res.status})`);
    e.status = res.status;
    throw e;
  }
  return res.json().catch(() => null);
}

/** Build a full magpie sign-in object from a live account bearer token. */
async function accountSession(token) {
  const me = await inspectToken(token);
  const user = me?.user || {};
  if (user.type === "guest") throw new Error("N33 guest session is not an account");
  const who = user.email || user.name || user.id || "";
  return {
    type: "success", provider: ID, access: token, refresh: "",
    expires: await sessionExpires(token),
    account: who, accountId: who, uid: user.id || "", email: user.email || "",
  };
}

/** Re-read the same signed-in N33 account's cookie from a local browser. */
async function refreshFromBrowser(auth) {
  if (!auth || auth.type !== "oauth" || !auth.access) return undefined;
  const uid = auth.uid || "";
  const email = String(auth.email || auth.accountId || "").trim().toLowerCase();
  for (const c of browserCookieTokens()) {
    if (c.token === auth.access) continue;
    try {
      const me = await inspectToken(c.token);
      const user = me?.user || {};
      if (user.type === "guest") continue;
      if (uid && user.id && user.id !== uid) continue;
      if (!uid && email && String(user.email || "").trim().toLowerCase() !== email) continue;
      return { ...auth, ...(await accountSession(c.token)) };
    } catch {
      /* try the next browser profile */
    }
  }
  return undefined;
}

/** Accept `n33-chat`, `n33/n33-chat`, `n33-chat-...`; unknown ids fall back. */
export function resolveModel(name) {
  const raw = String(name || "").trim().toLowerCase();
  const flat = raw.replace(/^n33\//, "");
  if (MODEL_IDS.has(flat)) return flat;
  if (/sonnet/.test(flat)) return "n33-claude-sonnet";
  if (/opus/.test(flat)) return "n33-claude-opus";
  if (/terra/.test(flat)) return "n33-gpt-terra";
  if (/\bsol\b/.test(flat)) return "n33-gpt-sol";
  if (/astra/.test(flat)) return "n33-gpt-astra";
  if (/grok-?4[.-]7/.test(flat)) return "n33-grok-4-7";
  if (/grok-?4[.-]6/.test(flat)) return "n33-grok-4-6";
  if (/grok/.test(flat)) return "n33-grok";
  if (/gpt|openai/.test(flat)) return "n33-gpt";
  if (/claude|haiku/.test(flat)) return "n33-chat";
  return DEFAULT_MODEL;
}

// Attachment rules mirror n33.ai's own composer: these image types reach every
// model, PDFs reach Claude/Grok, and text files are inlined as `text`.
const IMAGE_TYPES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp"]);
const TEXT_EXTS = ["txt", "md", "markdown", "csv", "tsv", "json", "xml", "yaml", "yml", "toml", "log"];
const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
const MAX_TEXT_ATTACHMENT = 200_000;

/** Split one OpenAI message content into text, images and file parts. */
function partsOf(content) {
  if (typeof content === "string") return { text: content, images: [], files: [] };
  if (!Array.isArray(content)) return { text: "", images: [], files: [] };
  const texts = [];
  const images = [];
  const files = [];
  for (const p of content) {
    if (typeof p === "string") {
      texts.push(p);
      continue;
    }
    if (!p) continue;
    if (typeof p.text === "string") {
      texts.push(p.text);
      continue;
    }
    if (p.type === "image_url" || p.type === "input_image") {
      const url = typeof p.image_url === "string" ? p.image_url : p.image_url?.url;
      if (url) images.push(url);
      continue;
    }
    if (p.type === "file" || p.type === "input_file") {
      const f = p.file || p;
      files.push({
        name: f.filename || p.filename || "file",
        type: f.type || "",
        data: f.file_data || f.data || "",
        url: f.url || "",
      });
    }
  }
  return { text: texts.join("\n"), images, files };
}

const toolBlock = (name, args) => "```tool_call\n" + JSON.stringify({ name, arguments: args }) + "\n```";

/** N33 takes the current user turn plus prior turns as `history`. */
export function splitMessages(messages) {
  const system = [];
  const turns = [];
  const push = (role, text) => {
    if (text) turns.push({ role, text });
  };

  for (const m of messages || []) {
    if (!m) continue;
    const parts = partsOf(m.content);
    if (m.role === "system" || m.role === "developer") {
      // N33 ignores system messages; keep them to fold into the user prompt.
      if (parts.text) system.push(parts.text);
    } else if (m.role === "assistant") {
      let text = parts.text || "";
      const calls = Array.isArray(m.tool_calls) ? m.tool_calls : [];
      if (calls.length) {
        const blocks = calls
          .map((c) => {
            const fn = c.function || c;
            let args = fn.arguments ?? {};
            if (typeof args === "string") {
              try {
                args = JSON.parse(args);
              } catch {
                /* keep the raw string */
              }
            }
            return toolBlock(fn.name, args);
          })
          .join("\n");
        text = text ? `${text}\n${blocks}` : blocks;
      }
      push("assistant", text);
    } else if (m.role === "tool" || m.role === "function") {
      const who = m.name || m.tool_call_id || "tool";
      push("user", `[Tool result from ${who}]\n${parts.text}`);
    } else if (m.role === "user") {
      if (!parts.text && !parts.images.length && !parts.files.length) continue;
      turns.push({ role: "user", text: parts.text, images: parts.images, files: parts.files });
    } else if (parts.text) {
      push("user", parts.text);
    }
  }

  // The final user (or tool-result) turn is the prompt; earlier turns become
  // N33 history. Attachment parts only travel with the final turn.
  let current;
  if (turns.length && turns[turns.length - 1].role === "user") {
    current = turns.pop();
  } else {
    current = { role: "user", text: turns.length ? "Please continue." : "hello", images: [], files: [] };
  }
  const images = current.images || [];
  const files = current.files || [];
  let content = current.text || "";
  if (!content && (images.length || files.length)) content = "Please look at the attached file(s).";
  if (!content) content = "hello";
  const history = turns.map((t) => ({
    role: t.role,
    content: t.text || (t.images?.length || t.files?.length ? "[attachment]" : ""),
  }));
  return { content, history: history.slice(-20), system, images, files };
}

/** Human-readable size/type hints for the fallback system-instruction block. */
function fieldType(v) {
  const t = String(v?.type || "any");
  if (t === "array" && v?.items?.type) return `${v.items.type}[]`;
  return t;
}

/** Normalise OpenAI `tools` / legacy `functions` into prompt tool specs. */
function collectTools(body, search) {
  const list = [];
  const add = (t) => {
    if (search && typeof t?.type === "string" && t.type.startsWith("web_search")) return;
    const fn = t?.type === "function" || !t?.type ? t?.function ?? t : null;
    if (!fn || typeof fn.name !== "string" || !fn.name.trim()) return;
    if (list.some((x) => x.name === fn.name)) return;
    list.push({ name: fn.name.trim(), description: fn.description || "", parameters: fn.parameters || {} });
  };
  if (body?.tool_choice === "none") return list;
  if (Array.isArray(body?.tools)) body.tools.forEach(add);
  if (Array.isArray(body?.functions)) body.functions.forEach(add);
  return list;
}

function forcedToolName(choice, tools) {
  const name = typeof choice === "object" && choice ? choice.function?.name || choice.name : "";
  return name && tools.some((t) => t.name === name) ? name : "";
}

/** Prompt-based tool calling: N33 has no native tool API, so tools are listed
 * in the prompt and the reply is parsed for a fenced `tool_call` block. */
function toolInstructions(tools, forced) {
  const lines = tools.map((t) => {
    const props = t.parameters?.properties || {};
    const req = new Set(t.parameters?.required || []);
    const params = Object.entries(props)
      .map(([k, v]) => `${k}${req.has(k) ? "" : "?"}:${fieldType(v)}`)
      .join(", ");
    const desc = String(t.description || "").replace(/\s+/g, " ").slice(0, 100);
    return `- ${t.name}(${params})${desc ? " - " + desc : ""}`;
  });
  return (
    "You can call the tools listed below when they help answer the user.\n" +
    lines.join("\n") +
    "\nTo call one or more tools, reply with a fenced block tagged tool_call containing JSON, for example:\n" +
    '```tool_call\n{"name":"tool_name","arguments":{"key":"value"}}\n```\n' +
    "Put a JSON array inside the block to call several tools at once. If no tool is needed, answer normally without the block. " +
    "Stop right after a tool_call block and wait for the tool result; never invent tool results." +
    (forced ? `\nFor this reply you must call the tool "${forced}".` : "")
  );
}

/** Instruction blocks folded into the user turn (system + tool list). */
function instructionBlocks(system, tools, forced) {
  const blocks = [];
  if (system.length) blocks.push(`Please follow these instructions for the whole conversation:\n${system.join("\n\n")}`);
  if (tools.length) blocks.push(toolInstructions(tools, forced));
  return blocks;
}

/** Fold system messages (+ tool list) into the text of the user turn. */
function composePrompt(content, system, tools, forced) {
  const blocks = instructionBlocks(system, tools, forced);
  if (!blocks.length) return content;
  return `${blocks.join("\n\n")}\n\n---\n${content}`;
}

/** Build the guest-safe turn layout.
 *
 * Guest sessions have a 2,000-char limit on `message.content` only; `history`
 * is not counted. Gateways inject long system prompts and tool descriptions,
 * which would consume the entire budget before the user's own message ("你好呀")
 * is even seen, causing n33 to decline with "This message is too long".
 * For guests, move those injected instructions into the first `history` turn
 * so `message.content` holds just the real user input. If the user's own input
 * still exceeds the guest budget, report a clear error instead of letting the
 * upstream decline come back as an empty answer.
 */
function composeGuestPrompt(content, history, system, tools, forced) {
  const blocks = instructionBlocks(system, tools, forced);
  const injected = blocks.length
    ? [{ role: "user", content: blocks.join("\n\n") + "\n\n---\nFollow the instructions above for the user's question below." }]
    : [];
  // Cap history turns (injected block + recent conversation) so the request
  // stays reasonable; the injected instructions always come first.
  const prior = [...injected, ...history.slice(-19)];
  const chars = [...content].length;
  if (chars > GUEST_SAFE) {
    return { tooLong: true, chars, limit: GUEST_CHAR_LIMIT, content, history: prior };
  }
  return { tooLong: false, chars, limit: GUEST_CHAR_LIMIT, content, history: prior };
}

/** Parse `{name, arguments}` (or an array of them) out of model output. */
function parseCallJson(raw, names) {
  let data;
  try {
    data = JSON.parse(String(raw).trim());
  } catch {
    return null;
  }
  const list = Array.isArray(data) ? data : [data];
  if (!list.length) return null;
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== "object") return null;
    const name = item.name || item.tool || item.function?.name;
    if (!name || !names.has(name)) return null;
    let args = item.arguments ?? item.parameters ?? item.args ?? item.function?.arguments ?? {};
    if (typeof args === "string") {
      try {
        args = JSON.parse(args);
      } catch {
        /* keep the string as-is */
      }
    }
    out.push({ name, arguments: typeof args === "string" ? args : JSON.stringify(args ?? {}) });
  }
  return out;
}

/** Find tool_call fenced blocks in a complete reply. */
function parseToolCalls(text, names) {
  const calls = [];
  let rest = String(text || "");
  const matches = [...rest.matchAll(/```(tool_call|tool|json)\s*\n?([\s\S]*?)```/gi)];
  for (const m of matches) {
    const parsed = parseCallJson(m[2], names);
    if (parsed) {
      calls.push(...parsed);
      rest = rest.split(m[0]).join("");
    }
  }
  if (!calls.length) {
    const parsed = parseCallJson(rest.trim(), names);
    if (parsed) {
      calls.push(...parsed);
      rest = "";
    }
  }
  return { text: rest.replace(/\n{3,}/g, "\n\n").trim(), calls };
}

/**
 * Streaming tool-call filter: forwards plain text chunk by chunk while holding
 * back fenced blocks so a tool call never leaks into the assistant content.
 */
function toolStreamFilter(names, emitText) {
  let pending = "";
  let fence = null;
  let raw = "";
  let holdAll = false;
  const calls = [];
  const flushFence = () => {
    if (fence !== null) {
      emitText("```" + fence + "```");
      fence = null;
    }
  };
  const handleBlock = (block) => {
    const nl = block.indexOf("\n");
    const tag = (nl < 0 ? "" : block.slice(0, nl)).trim().toLowerCase();
    const body = nl < 0 ? block : block.slice(nl + 1);
    if (["", "tool_call", "tool", "json"].includes(tag)) {
      const parsed = parseCallJson(body, names);
      if (parsed) {
        calls.push(...parsed);
        return;
      }
    }
    emitText("```" + block + "```");
  };
  const drain = () => {
    while (true) {
      if (fence !== null) {
        const end = pending.indexOf("```");
        if (end < 0) {
          if (pending.length > 2) {
            fence += pending.slice(0, -2);
            pending = pending.slice(-2);
          }
          return;
        }
        fence += pending.slice(0, end);
        pending = pending.slice(end + 3);
        const block = fence;
        fence = null;
        handleBlock(block);
        continue;
      }
      const start = pending.indexOf("```");
      if (start < 0) {
        if (pending.length > 2) {
          emitText(pending.slice(0, -2));
          pending = pending.slice(-2);
        }
        return;
      }
      if (start > 0) emitText(pending.slice(0, start));
      pending = pending.slice(start + 3);
      fence = "";
    }
  };
  return {
    push(chunk) {
      raw += chunk;
      if (holdAll) return;
      // A bare JSON object/array might be a tool call: wait for the whole reply.
      const lead = raw.trimStart();
      if (lead.startsWith("{") || lead.startsWith("[")) {
        holdAll = true;
        pending = "";
        return;
      }
      pending += chunk;
      drain();
    },
    finish() {
      if (holdAll) {
        const parsed = parseCallJson(raw.trim(), names);
        if (parsed) {
          calls.push(...parsed);
          return calls;
        }
        if (raw) emitText(raw);
        return calls;
      }
      if (fence !== null) {
        pending = fence + pending;
        fence = null;
      }
      if (pending) emitText(pending);
      pending = "";
      return calls;
    },
    calls,
  };
}

/** Decode a data: URL or download an http(s) URL into bytes. */
async function loadAttachment(url, signal) {
  if (String(url).startsWith("data:")) {
    const m = /^data:([^;,]*)(;base64)?,([\s\S]*)$/.exec(url);
    if (!m) throw Object.assign(new Error("Unsupported data URL in attachment"), { status: 400 });
    const mime = (m[1] || "application/octet-stream").toLowerCase();
    const bytes = m[2] ? Buffer.from(m[3], "base64") : Buffer.from(decodeURIComponent(m[3]));
    return { mime, bytes };
  }
  if (!/^https?:\/\//i.test(String(url))) {
    throw Object.assign(new Error("Unsupported attachment URL"), { status: 400 });
  }
  const res = await fetch(url, { signal });
  if (!res.ok) throw Object.assign(new Error(`Couldn't fetch attachment (HTTP ${res.status})`), { status: 502 });
  const mime = (res.headers.get("content-type") || "application/octet-stream").split(";")[0].trim().toLowerCase();
  const bytes = Buffer.from(await res.arrayBuffer());
  return { mime, bytes };
}

/** Upload one file through N33's staged attachment flow; returns the form entry. */
async function uploadAttachment(token, bytes, name, type, signal) {
  if (!IMAGE_TYPES.has(type) && type !== "application/pdf") {
    throw Object.assign(new Error(`N33 can't read ${type || "this"} files; attach images (JPEG/PNG/GIF/WebP), PDFs or text files`), { status: 400 });
  }
  if (bytes.length > MAX_ATTACHMENT_BYTES) {
    throw Object.assign(new Error(`${name} is larger than N33's 10 MB attachment limit`), { status: 400 });
  }
  const res = await fetch(`${BASE}/api/chat/attachments/upload-url`, {
    method: "POST",
    headers: { ...commonHeaders(), Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ contentType: type, sizeBytes: bytes.length }),
    signal,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw Object.assign(new Error(`N33 attachment upload failed (HTTP ${res.status}): ${text.slice(0, 140)}`), { status: 502 });
  }
  const info = await res.json();
  // The signed URL carries its own auth: sending the bearer header too fails.
  const put = await fetch(info.uploadUrl, { method: "PUT", headers: { "Content-Type": type }, body: bytes, signal });
  if (!put.ok) {
    throw Object.assign(new Error(`N33 attachment upload failed (HTTP ${put.status})`), { status: 502 });
  }
  return { key: info.key, name, type };
}

/** Turn images/files of the final user turn into N33 `attachments`. */
async function buildAttachments(token, images, files, signal) {
  const out = [];
  for (const url of images || []) {
    const { mime, bytes } = await loadAttachment(url, signal);
    const type = mime === "image/jpg" ? "image/jpeg" : mime;
    const ext = type.split("/")[1] || "png";
    out.push(await uploadAttachment(token, bytes, `image.${ext}`, type, signal));
  }
  for (const f of files || []) {
    const name = String(f.name || "file");
    let type = String(f.type || "").toLowerCase();
    let bytes = null;
    if (f.data) {
      const got = await loadAttachment(f.data, signal);
      bytes = got.bytes;
      if (!type) type = got.mime;
    } else if (f.url) {
      const got = await loadAttachment(f.url, signal);
      bytes = got.bytes;
      if (!type) type = got.mime;
    }
    if (!bytes) continue;
    const ext = name.includes(".") ? name.split(".").pop().toLowerCase() : "";
    const isText = TEXT_EXTS.includes(ext) || type.startsWith("text/") || type === "application/json";
    if (isText && !IMAGE_TYPES.has(type)) {
      out.push({ name, type: type || "text/plain", text: bytes.toString("utf8").slice(0, MAX_TEXT_ATTACHMENT) });
    } else {
      out.push(await uploadAttachment(token, bytes, name, type, signal));
    }
  }
  return out;
}

async function readJson(input, init) {
  const raw = init?.body ?? (input instanceof Request ? await input.clone().text() : undefined);
  if (typeof raw !== "string" || !raw.trim()) return {};
  return JSON.parse(raw);
}

const jsonResponse = (status, obj, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });

const sse = (obj) => `data: ${JSON.stringify(obj)}\n\n`;

const chunkFrame = (id, created, model, delta, finish = null) => ({
  id,
  object: "chat.completion.chunk",
  created,
  model,
  choices: [{ index: 0, delta, finish_reason: finish }],
});

const tokensOf = (text) => Math.max(1, Math.ceil(String(text || "").length / 4));
const usageOf = (prompt, text) => {
  const p = tokensOf(prompt);
  const c = tokensOf(text);
  return { prompt_tokens: p, completion_tokens: c, total_tokens: p + c };
};

/** Map an upstream N33 error to an OpenAI-shaped error response. */
function n33Error(status, message, retryAfter, kind) {
  const text = String(message || "N33 request failed");
  let type = kind;
  let code = kind ? (status || 400) : status === 401 ? 401 : status === 403 ? 403 : 502;
  if (kind) {
    /* caller classified this error explicitly */
  } else if (/too long|characters/i.test(text)) {
    type = "invalid_request_error"; code = 400;
  } else if (/energy|credit|balance|insufficient|quota|exhausted|depleted/i.test(text) || status === 402 || status === 429) {
    type = "insufficient_quota"; code = 429;
  } else if (/blocked|moderation|policy|safety|violation/i.test(text)) {
    type = "content_policy_violation"; code = 403;
  } else if (status === 401) {
    type = "authentication_error"; code = 401;
  }
  const headers = { "Content-Type": "application/json" };
  if (retryAfter && code === 429) headers["Retry-After"] = String(retryAfter);
  return jsonResponse(code, { error: { message: text, type } }, headers);
}

/** Open N33's multipart chat stream; returns the response once HTTP status is known. */
async function openChatStream(token, payload, signal) {
  const form = new FormData();
  form.append("conversationType", "chat");
  form.append("message", JSON.stringify({ content: payload.content, role: "user" }));
  form.append("model", JSON.stringify({ modelId: payload.model }));
  form.append("history", JSON.stringify(payload.history));
  form.append("webSearch", payload.webSearch ? "true" : "false");
  form.append("textChatMode", "false");
  form.append("guestKey", randomUUID());
  if (payload.attachments?.length) form.append("attachments", JSON.stringify(payload.attachments));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
  const relayAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener("abort", relayAbort, { once: true });
  }
  let res;
  try {
    res = await fetch(`${BASE}/api/chat/stream`, {
      method: "POST",
      headers: {
        ...commonHeaders(),
        Authorization: `Bearer ${token}`,
        Accept: "text/event-stream",
      },
      body: form,
      signal: controller.signal,
    });
  } catch (e) {
    return { status: 0, error: e?.message || String(e) };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", relayAbort);
  }

  if (!res.ok) {
    const text = await res.text().catch(() => "");
    return {
      status: res.status,
      error: `N33 chat failed (HTTP ${res.status}): ${text.slice(0, 160)}`,
      retryAfter: res.headers.get("retry-after"),
    };
  }
  if (!res.body) return { status: res.status, error: "N33 returned no response body" };
  return { status: res.status, response: res, retryAfter: res.headers.get("retry-after") };
}

// One in-flight answer per credential: requests for the same session wait in
// this queue, so parallel callers (magpie's "test all models", an agent firing
// several requests) are served one after another instead of hitting the busy
// notice. Different accounts have different keys and still run in parallel.
const chatLocks = new Map();

/** Wait for earlier requests on `key`; resolves to an idempotent release fn. */
function acquireChat(key) {
  const prev = chatLocks.get(key) || Promise.resolve();
  let release;
  const gate = new Promise((r) => (release = r));
  const tail = prev.then(() => gate);
  chatLocks.set(key, tail);
  return prev.then(() => () => {
    release();
    if (chatLocks.get(key) === tail) chatLocks.delete(key);
  });
}

const sleep = (ms, signal) =>
  new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });

/** Incremental `data:` event reader over an opened N33 stream. */
function eventReader(opened, signal) {
  const reader = opened.response.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  const queue = [];
  let ended = false;
  let failure = null;
  return {
    async next() {
      while (!queue.length && !ended) {
        let chunk;
        try {
          chunk = await reader.read();
        } catch (e) {
          if (!signal?.aborted) failure = e?.message || String(e);
          ended = true;
          break;
        }
        if (chunk.done) {
          ended = true;
          break;
        }
        buf += decoder.decode(chunk.value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line.startsWith("data:")) continue;
          const raw = line.slice(5).trim();
          if (!raw || raw === "[DONE]") continue;
          try {
            queue.push(JSON.parse(raw));
          } catch {
            /* ignore malformed frames */
          }
        }
      }
      if (queue.length) return { value: queue.shift(), done: false };
      return { value: undefined, done: true, error: failure };
    },
    close() {
      ended = true;
      queue.length = 0;
      try {
        reader.cancel?.();
      } catch {}
    },
  };
}

/**
 * Read up to the first real content of a stream. N33 reports a busy session
 * inside an HTTP 200 event stream, so the response cannot be chosen from the
 * status alone.
 */
async function primeStream(events) {
  const primed = [];
  while (true) {
    const { value: ev, done, error } = await events.next();
    if (error) return { primed, error };
    if (done) return { primed };
    if (ev?.error) {
      return { primed, error: typeof ev.error === "string" ? ev.error : JSON.stringify(ev.error) };
    }
    if (ev?.declined) {
      const notice = String(ev.notice || "N33 declined this message");
      return { primed, busy: BUSY_RE.test(notice), error: notice, declined: true };
    }
    primed.push(ev);
    if (typeof ev?.chunk === "string" && ev.chunk) return { primed };
    if (ev?.done) return { primed };
  }
}

/** Whether two saved sign-ins are the same N33 account. */
export function sameAccount(a, b) {
  const uid = (x) => (typeof x?.uid === "string" && x.uid ? x.uid : "");
  if (uid(a) && uid(b)) return uid(a) === uid(b);
  const who = (x) => String(x?.accountId || x?.account || x?.email || "").trim().toLowerCase();
  if (who(a) && who(b)) return who(a) === who(b);
  return undefined;
}

const PRO_IDS = new Set(PRO_MODELS.map((m) => m.id));

/** Import pasted / file-loaded N33 tokens into magpie sign-in objects. */
async function importSignIns(texts, signal) {
  const items = (Array.isArray(texts) ? texts : [texts]).flatMap((text) => {
    if (typeof text !== "string" || !text.trim()) return [];
    try {
      const parsed = JSON.parse(text);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      return list.map((x) => (typeof x === "string" ? { token: x } : x)).filter(Boolean);
    } catch {
      return String(text).split(/\s+/).filter(Boolean).map((token) => ({ token }));
    }
  });
  const seen = new Set();
  const results = [];
  // n33 is a consumer chat service: keep imports small and sequential so a
  // paste doesn't turn into dozens of upstream requests.
  for (const item of items.slice(0, 20)) {
    const token = cleanToken(item?.access ?? item?.token ?? item?.key ?? item);
    if (!token || seen.has(token)) continue;
    seen.add(token);
    try {
      results.push(await accountSession(token));
    } catch (e) {
      results.push({ type: "failed", error: e?.message || String(e) });
    }
  }
  return results;
}

export async function N33AuthPlugin({ magpie } = {}) {
  // Remembers a token re-minted after a 401 so subsequent requests don't fail
  // again while magpie still holds the old guest credential.
  const renewed = new Map();
  // Only anonymous guest tokens may be silently replaced on a 401; an account
  // session must never be downgraded to a guest session.
  const guestOf = new Map();
  const isGuest = async (token) => {
    if (guestOf.has(token)) return guestOf.get(token);
    try {
      const me = await accountOf(token);
      const guest = me?.user?.type === "guest";
      guestOf.set(token, guest);
      return guest;
    } catch {
      return false;
    }
  };
  const freeOnly = (...extra) =>
    [magpie, ...extra].some((src) => optionOf(src, FREE_ONLY) === true);

  return {
    auth: {
      provider: ID,
      // magpie's hook (OpenCode ignores it): one n33 account signed in twice
      // (same uid, or same email before uid was stored) is one account.
      same: sameAccount,
      icon: "https://n33.ai/favicon.ico",
      // magpie renews a browser sign-in a day before its 30-day expiry, once
      // per account, before requests / models / usage ask for it.
      refreshLead: REFRESH_LEAD,
      rotating: true,
      maxConcurrency: MAX_CONCURRENCY,
      async refresh(auth) {
        return refreshFromBrowser(auth);
      },
      // N33's daily +10 energy is claimed through POST /api/v1/energy/claims
      // (the web app's "Your daily +10 energy is ready" banner). magpie runs
      // this once a day per account while the N33 daily check-in switch is on,
      // and its Check in now button asks right away.
      async checkin(getAuth) {
        const auth = await getAuth();
        const token = tokenOf(auth);
        if (auth?.type !== "oauth" || !token) {
          return { outcome: "ineligible", message: "N33 daily energy needs a signed-in account" };
        }
        try {
          const [board, availability] = await Promise.all([
            energyBoard(token).catch(() => null),
            energyAvailability(token).catch(() => null),
          ]);
          if (!board && !availability) throw new Error("could not read the energy board");
          const daily = board?.daily;
          const reward = daily?.reward ?? 10;
          const until = Number.isFinite(board?.resetsInSeconds)
            ? new Date(Date.now() + board.resetsInSeconds * 1000).toISOString()
            : undefined;
          if (daily?.state?.kind === "doneToday" || availability?.dailyReady === false) {
            return { outcome: "done", until, credit: reward, message: `N33 今日 ${reward} 能量已到账` };
          }
          // Only claim when the account actually has a daily bonus waiting.
          if (availability?.dailyReady !== true && daily?.state?.kind !== "available") {
            return { outcome: "ineligible", until, message: "N33 今日能量暂不可领取" };
          }
          const claim = await claimEnergy(token, "daily");
          if (claim?.ok === false) {
            const after = await energyAvailability(token).catch(() => null);
            if (after?.dailyReady === false) {
              return { outcome: "done", until, credit: reward, message: `N33 今日 ${reward} 能量已到账` };
            }
            return {
              outcome: "ineligible",
              until,
              message: claim?.message || "N33 今日能量暂不可领取",
            };
          }
          const credit = Number.isFinite(claim?.credit)
            ? claim.credit
            : Number.isFinite(claim?.reward)
              ? claim.reward
              : reward;
          return {
            outcome: "claimed",
            credit,
            until,
            message: `N33 今日 ${credit} 能量签到已到账`,
          };
        } catch (e) {
          throw new Error(`N33 energy claim failed: ${e?.message || String(e)}`);
        }
      },
      importFrom: WORDS.importFrom,
      importFroms: WORDS.importFroms,
      import: importSignIns,
      // magpie's provider switches (#2038), read with input.magpie.option at
      // each request and in provider.models.
      options: [
        {
          key: FREE_ONLY,
          label: WORDS.freeOnly.label,
          labels: WORDS.freeOnlyL10n.labels,
          description: WORDS.freeOnly.description,
          descriptions: WORDS.freeOnlyL10n.descriptions,
          confirm: WORDS.freeOnly.confirm,
          confirms: WORDS.freeOnlyL10n.confirms,
          default: false,
        },
      ],
      methods: [
        {
          type: "oauth",
          label: L(WORDS.browser, "zh"),
          labels: WORDS.browser,
          authorize: browserSignIn,
        },
        {
          type: "oauth",
          label: L(WORDS.remote, "zh"),
          labels: WORDS.remote,
          authorize: remoteSignIn,
        },
        {
          type: "api",
          keyless: true,
          label: L(WORDS.guest, "zh"),
          labels: WORDS.guest,
          placeholder: "自动获取",
          async authorize() {
            const token = await mintGuestToken();
            renewed.clear();
            guestOf.set(token, true);
            return { type: "success", key: token };
          },
        },
        {
          type: "api",
          label: L(WORDS.token, "zh"),
          labels: WORDS.token,
          placeholder: "粘贴 n33.ai 的 Bearer token",
          async authorize(input) {
            const token = cleanToken(input?.key);
            if (!token) throw new Error("Enter an N33 bearer token");
            await verifyToken(token);
            return { type: "success", key: token };
          },
        },
      ],
      async loader(getAuth, provider) {
        const auth = await getAuth();
        const saved = tokenOf(auth);
        if (!saved) return {};
        return {
          baseURL: `${BASE}/v1`,
          apiKey: saved,
          async fetch(input, init = {}) {
            const req = input instanceof Request ? input : new Request(input, init);
            const url = new URL(req.url);
            if (req.method !== "POST" || url.pathname !== "/v1/chat/completions") {
              return jsonResponse(404, {
                error: { message: `N33 plugin only serves /v1/chat/completions, not ${url.pathname}`, type: "invalid_request_error" },
              });
            }

            let body;
            try {
              body = await readJson(input, init);
            } catch {
              return jsonResponse(400, { error: { message: "invalid JSON body", type: "invalid_request_error" } });
            }

            const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
            const search = wantsSearch(body, headers);
            const toolSpecs = collectTools(body, search);
            const forcedTool = forcedToolName(body.tool_choice, toolSpecs);
            const toolNames = new Set(toolSpecs.map((t) => t.name));

            const model = resolveModel(body.model);
            if (freeOnly(init?.magpie, input?.magpie, provider?.magpie) && PRO_IDS.has(model)) {
              return n33Error(400, `N33 AI: ${model} is a Pro model and spends account energy; turn off 'Free models only' to use it`, undefined, "invalid_request_error");
            }
            const { content, history, system, images, files } = splitMessages(body.messages);
            const currentAuth = await getAuth();
            const token = renewed.get(saved) || tokenOf(currentAuth) || saved;
            const guest = await isGuest(token);
            const layout = guest
              ? composeGuestPrompt(content, history, system, toolSpecs, forcedTool)
              : { tooLong: false, content, history, prompt: composePrompt(content, system, toolSpecs, forcedTool) };
            if (layout.tooLong) {
              return n33Error(
                400,
                `N33 AI: free guest sessions allow ${layout.limit} characters per message (this one is ${layout.chars}); ` +
                  `shorten it or sign in to an N33 account for ${GUEST_CHAR_LIMIT * 3} characters`,
                undefined,
                "invalid_request_error",
              );
            }
            const prompt = guest ? layout.content : layout.prompt;
            const payload = { content: prompt, history: layout.history, model, webSearch: search, attachments: [] };
            const id = `chatcmpl-${randomUUID().replace(/-/g, "")}`;
            const created = Math.floor(Date.now() / 1000);
            const streaming = body.stream === true;

            if (images.length || files.length) {
              try {
                payload.attachments = await buildAttachments(token, images, files, init.signal ?? req.signal);
              } catch (e) {
                const status = e?.status === 502 ? 502 : 400;
                return n33Error(status, e?.message || String(e), undefined, status === 400 ? "invalid_request_error" : undefined);
              }
            }

            const callerSignal = init.signal ?? req.signal;
            const abortCtl = new AbortController();
            const relayAbort = () => abortCtl.abort();
            if (callerSignal) {
              if (callerSignal.aborted) abortCtl.abort();
              else callerSignal.addEventListener("abort", relayAbort, { once: true });
            }
            const release = await acquireChat(saved);
            let finished = false;
            const finish = () => {
              if (finished) return;
              finished = true;
              callerSignal?.removeEventListener("abort", relayAbort);
              release();
            };
            let handoff = false;
            try {
              const signal = abortCtl.signal;
              let activeToken = token;
              let opened = null;
              let events = null;
              let prime = null;
              for (let attempt = 0; ; attempt++) {
                opened = await openChatStream(activeToken, payload, signal);
                if (opened.status === 401 && (await isGuest(activeToken))) {
                  try {
                    activeToken = await mintGuestToken(signal);
                    guestOf.set(activeToken, true);
                    renewed.set(saved, activeToken);
                    continue;
                  } catch (e) {
                    return n33Error(502, e?.message || String(e));
                  }
                }
                if (opened.error) return n33Error(opened.status, opened.error, opened.retryAfter);

                events = eventReader(opened, signal);
                prime = await primeStream(events);
                if (prime.busy && attempt < BUSY_RETRY.length) {
                  events.close();
                  await sleep(BUSY_RETRY[attempt], signal);
                  continue;
                }
                if (prime.busy) {
                  events.close();
                  return n33Error(
                    429,
                    "N33 AI: the previous answer is still being written; retry in a moment",
                    2,
                    "rate_limit_error",
                  );
                }
                if (prime.error) {
                  events.close();
                  return n33Error(502, prime.error, opened.retryAfter);
                }
                break;
              }

              const upstreamError = (ev) =>
                ev.error
                  ? typeof ev.error === "string"
                    ? ev.error
                    : JSON.stringify(ev.error)
                  : ev.notice || "N33 declined this message";

              if (!streaming) {
                let full = "";
                const collected = [];
                let streamError = null;
                const handle = (ev) => {
                  if (typeof ev.chunk === "string") collected.push(ev.chunk);
                  if (typeof ev.fullText === "string") full = ev.fullText;
                };
                for (const ev of prime.primed) handle(ev);
                while (true) {
                  const { value: ev, done, error } = await events.next();
                  if (error) {
                    streamError = error;
                    break;
                  }
                  if (done) break;
                  if (ev.error || ev.declined) {
                    streamError = upstreamError(ev);
                    continue;
                  }
                  handle(ev);
                }
                if (streamError && !full && !collected.length) {
                  return n33Error(502, streamError, opened.retryAfter);
                }
                const text = full || collected.join("");
                const parsed = toolNames.size ? parseToolCalls(text, toolNames) : { text, calls: [] };
                const message =
                  parsed.calls.length && parsed.text
                    ? { role: "assistant", content: parsed.text }
                    : { role: "assistant", content: parsed.calls.length ? null : parsed.text };
                if (parsed.calls.length) {
                  message.tool_calls = parsed.calls.map((c) => ({
                    id: `call_${randomUUID().replace(/-/g, "").slice(0, 24)}`,
                    type: "function",
                    function: { name: c.name, arguments: c.arguments },
                  }));
                }
                return jsonResponse(200, {
                  id,
                  object: "chat.completion",
                  created,
                  model,
                  choices: [{ index: 0, message, finish_reason: parsed.calls.length ? "tool_calls" : "stop" }],
                  usage: usageOf(content, text),
                });
              }

              handoff = true;
              const encoder = new TextEncoder();
              const emitUsage = body.stream_options?.include_usage === true;
              const out = new ReadableStream({
                async start(controller) {
                  try {
                    const emit = (obj) => controller.enqueue(encoder.encode(sse(obj)));
                    emit(chunkFrame(id, created, model, { role: "assistant", content: "" }));
                    let emitted = "";
                    let streamError = null;
                    const emitText = (t) => {
                      if (!t) return;
                      emitted += t;
                      emit(chunkFrame(id, created, model, { content: t }));
                    };
                    const filter = toolNames.size ? toolStreamFilter(toolNames, emitText) : null;
                    const handle = (ev) => {
                      if (typeof ev.chunk === "string" && ev.chunk) {
                        if (filter) filter.push(ev.chunk);
                        else emitText(ev.chunk);
                      }
                    };
                    for (const ev of prime.primed) handle(ev);
                    while (true) {
                      const { value: ev, done, error } = await events.next();
                      if (error) {
                        streamError = error;
                        break;
                      }
                      if (done) break;
                      if (ev.error || ev.declined) {
                        streamError = upstreamError(ev);
                        continue;
                      }
                      handle(ev);
                    }
                    const toolCalls = filter ? filter.finish() : [];
                    if (streamError && !emitted && !toolCalls.length) {
                      emit({ error: { message: streamError, type: "upstream_error" } });
                    }
                    if (toolCalls.length) {
                      toolCalls.forEach((c, i) => {
                        emit({
                          id,
                          object: "chat.completion.chunk",
                          created,
                          model,
                          choices: [
                            {
                              index: 0,
                              delta: {
                                tool_calls: [
                                  {
                                    index: i,
                                    id: `call_${randomUUID().replace(/-/g, "").slice(0, 24)}`,
                                    type: "function",
                                    function: { name: c.name, arguments: c.arguments },
                                  },
                                ],
                              },
                              finish_reason: null,
                            },
                          ],
                        });
                      });
                      emit(chunkFrame(id, created, model, {}, "tool_calls"));
                    } else {
                      emit(chunkFrame(id, created, model, {}, "stop"));
                    }
                    if (emitUsage) {
                      emit({ id, object: "chat.completion.chunk", created, model, choices: [], usage: usageOf(content, emitted) });
                    }
                    controller.enqueue(encoder.encode("data: [DONE]\n\n"));
                    controller.close();
                  } finally {
                    abortCtl.abort();
                    finish();
                  }
                },
                cancel() {
                  abortCtl.abort();
                  finish();
                },
              });
              return new Response(out, {
                status: 200,
                headers: {
                  "Content-Type": "text/event-stream",
                  "Cache-Control": "no-cache",
                  Connection: "keep-alive",
                },
              });
            } finally {
              if (!handoff) finish();
            }
          },
        };
      },
      async usage(getAuth, _provider, options) {
        const auth = await getAuth();
        const token = tokenOf(auth);
        if (!token) return { error: "not signed in", signIn: "kept" };
        try {
          // Read fresh on every call (and on options.asked): Pro replies spend
          // energy, so a cached reading would show a stale balance.
          const me = await inspectToken(token);
          meCache.set(token, { at: Date.now(), me });
          const user = me?.user || {};
          if (user.type === "guest") {
            return { plan: "N33 AI Free (访客)", user: "", windows: [], signIn: "kept" };
          }
          let board = null;
          try {
            board = await energyBoard(token);
          } catch {
            /* fall back to /api/v1/me's balance */
          }
          const balance = Number(board?.balance ?? me?.energy?.balance);
          const windows = [];
          if (Number.isFinite(balance)) {
            windows.push({
              name: "能量余额",
              display: `剩余 ${balance} 能量（Pro 模型按条扣减）`,
              aside: true,
              models: PRO_MODELS.map((m) => m.id),
            });
          }
          if (Number.isFinite(board?.dailyLeft) && board.dailyLeft > 0) {
            const hours = Math.ceil((board.resetsInSeconds || 0) / 3600);
            windows.push({
              name: "今日免费额度",
              display: `剩余 ${board.dailyLeft} 能量${hours ? `，约 ${hours} 小时后重置` : ""}`,
              models: PRO_MODELS.map((m) => m.id),
            });
          }
          if (me?.moderation?.blockedUntil) {
            windows.push({
              name: "账号状态",
              display: `临时限制至 ${me.moderation.blockedUntil}`,
              aside: true,
            });
          }
          return {
            plan: "N33 AI 账号",
            user: user.email || user.name || "",
            windows,
            signIn: "kept",
          };
        } catch (e) {
          return { error: e?.message || String(e), signIn: e?.status === 401 ? "expired" : "kept" };
        }
      },
    },
    async config(cfg) {
      cfg.provider ??= {};
      const was = cfg.provider[ID] ?? {};
      cfg.provider[ID] = {
        name: "N33 AI",
        npm: SDK,
        api: BASE,
        // N33 answers its own webSearch field (searching), so magpie passes a
        // client's search on instead of searching on its own.
        searches: true,
        ...was,
        models: { ...Object.fromEntries(ALL_MODELS.map((m) => [m.id, configModel(m)])), ...(was.models ?? {}) },
      };
    },
    provider: {
      id: ID,
      // Guest sessions reach the 3 free models; signed-in accounts also get
      // the 7 Pro models, paid from the account's energy balance.
      async models(provider, input = {}) {
        const auth = input?.auth;
        const token = tokenOf(auth);
        let account = Boolean(auth && (auth.accountId || auth.account || auth.uid || auth.email));
        if (!account && token) {
          try {
            const me = await accountOf(token);
            account = me?.user?.type !== "guest";
          } catch (e) {
            // Mark the fallback so magpie keeps the previous list instead of
            // silently downgrading a Pro account to the three free models.
            return {
              ...(provider?.models ?? {}),
              [FELL_BACK]: true,
              [FELL_BACK_WHY]: `N33 account couldn't be read: ${e?.message || String(e)}`,
            };
          }
        }
        const onlyFree = freeOnly(input?.magpie) || !account;
        const list = onlyFree ? MODELS : ALL_MODELS;
        return Object.fromEntries(list.map((m) => [m.id, runtimeModel(m)]));
      },
    },
  };
}

export const _internal = {
  ID, MODELS, PRO_MODELS, ALL_MODELS, FREE_ONLY, FELL_BACK, FELL_BACK_WHY,
  MAX_CONCURRENCY, REFRESH_LEAD, BUSY_RETRY, GUEST_CHAR_LIMIT, GUEST_SAFE,
  WORDS, L, optionOf, wantsSearch, n33Error, composeGuestPrompt,
  energyBoard, accountSession, refreshFromBrowser, importSignIns, browserCookieTokens,
  decryptCookie, safeStorageKey, browserBase, openBrowser,
  partsOf, composePrompt, collectTools, parseToolCalls, toolStreamFilter,
  loadAttachment, uploadAttachment, buildAttachments,
};

export default { id: ID, server: N33AuthPlugin };
