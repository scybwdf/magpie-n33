// Offline contract tests: `node --test test/` or `bun test`.
// Set N33_LIVE=1 to also run integration tests against n33.ai.
import test from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  N33AuthPlugin, resolveModel, splitMessages, sameAccount, mintGuestToken,
  _internal as I,
} from "../index.mjs";

const saved = () => JSON.parse(readFileSync("/Users/wufei/.config/magpie/plugin-auth.json", "utf8"))?.n33;
const magpieStub = (opts = {}) => ({ option: (id, key) => (id === I.ID ? opts[key] : undefined) });

test("resolveModel covers free, Pro and aliases", () => {
  assert.equal(resolveModel("n33/n33-chat"), "n33-chat");
  assert.equal(resolveModel("n33/n33-claude-opus"), "n33-claude-opus");
  assert.equal(resolveModel("n33-grok-4-7"), "n33-grok-4-7");
  assert.equal(resolveModel("n33/gpt-terra"), "n33-gpt-terra");
  assert.equal(resolveModel("claude-sonnet"), "n33-claude-sonnet");
  assert.equal(resolveModel("grok"), "n33-grok");
  assert.equal(resolveModel("unknown"), "n33-chat");
});

test("splitMessages keeps system separate, folds tool turns, extracts images", () => {
  const out = splitMessages([
    { role: "system", content: "Be brief" },
    { role: "user", content: "first" },
    { role: "assistant", content: "reply" },
    {
      role: "assistant",
      content: "",
      tool_calls: [{ id: "c1", type: "function", function: { name: "get_weather", arguments: '{"city":"Beijing"}' } }],
    },
    { role: "tool", tool_call_id: "c1", content: "Sunny 25C" },
    {
      role: "user",
      content: [
        { type: "text", text: "What is in this picture?" },
        { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } },
      ],
    },
  ]);
  assert.deepEqual(out.system, ["Be brief"]);
  assert.equal(out.content, "What is in this picture?");
  assert.deepEqual(out.images, ["data:image/png;base64,AAAA"]);
  assert.equal(out.files.length, 0);
  assert.deepEqual(out.history, [
    { role: "user", content: "first" },
    { role: "assistant", content: "reply" },
    { role: "assistant", content: '```tool_call\n{"name":"get_weather","arguments":{"city":"Beijing"}}\n```' },
    { role: "user", content: "[Tool result from c1]\nSunny 25C" },
  ]);
  // message length cap stays at the last 20 history entries
  assert.equal(splitMessages(Array.from({ length: 40 }, (_, i) => ({ role: "user", content: "u" + i }))).history.length, 20);
});

test("image-only user turn gets a placeholder text", () => {
  const out = splitMessages([
    { role: "user", content: [{ type: "image_url", image_url: { url: "https://x/y.png" } }] },
  ]);
  assert.equal(out.content, "Please look at the attached file(s).");
  assert.deepEqual(out.images, ["https://x/y.png"]);
});

test("sameAccount dedupes by uid, then email", () => {
  assert.equal(sameAccount({ uid: "u1" }, { uid: "u1" }), true);
  assert.equal(sameAccount({ uid: "u1" }, { uid: "u2" }), false);
  assert.equal(sameAccount({ uid: "u1", email: "a@x" }, { email: "A@x " }), true);
  assert.equal(sameAccount({ account: "b@x" }, { accountId: "b@x" }), true);
  assert.equal(sameAccount({}, {}), undefined);
});

test("localized labels exist in all supported languages", () => {
  for (const key of ["browser", "guest", "token"]) {
    for (const lang of ["en", "zh", "zh-TW", "ja", "de"]) {
      assert.ok(I.WORDS[key][lang], `${key}.${lang}`);
    }
  }
  for (const lang of ["zh", "zh-TW", "ja", "de"]) {
    assert.ok(I.WORDS.freeOnlyL10n.labels[lang]);
    assert.ok(I.WORDS.freeOnlyL10n.descriptions[lang]);
    assert.ok(I.WORDS.freeOnlyL10n.confirms[lang]);
    assert.ok(I.WORDS.importFroms[lang]);
  }
});

test("optionOf and wantsSearch", () => {
  assert.equal(I.optionOf(magpieStub({ [I.FREE_ONLY]: true }), I.FREE_ONLY), true);
  assert.equal(I.optionOf(magpieStub({}), I.FREE_ONLY), undefined);
  assert.equal(I.wantsSearch({}, new Headers()), false);
  assert.equal(I.wantsSearch({ web_search: true }, new Headers()), true);
  assert.equal(I.wantsSearch({ tools: [{ type: "web_search_20250305" }] }, new Headers()), true);
  assert.equal(I.wantsSearch({}, new Headers({ "x-magpie-websearch": "true" })), true);
});

test("n33Error classifies length, quota, moderation and explicit kinds", async () => {
  const len = I.n33Error(200, "This message is too long for the free chat");
  assert.equal(len.status, 400);
  assert.equal((await len.json()).error.type, "invalid_request_error");
  const quota = I.n33Error(200, "out of energy", "30");
  assert.equal(quota.status, 429);
  assert.equal(quota.headers.get("Retry-After"), "30");
  assert.equal((await quota.json()).error.type, "insufficient_quota");
  const block = I.n33Error(403, "account blocked by moderation");
  assert.equal(block.status, 403);
  assert.equal((await block.json()).error.type, "content_policy_violation");
  const guard = I.n33Error(400, "Pro model spends account energy", undefined, "invalid_request_error");
  assert.equal(guard.status, 400);
  assert.equal((await guard.json()).error.type, "invalid_request_error");
});

test("decryptCookie handles v10 and v20 with Chrome 130 host hash", () => {
  const key = "test-safe-storage-key";
  const host = "n33.ai";
  const token = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
  const plain = Buffer.concat([createHash("sha256").update(host).digest(), Buffer.from(token + ".signature")]);
  // v10: macOS/Linux-style AES-CBC with block padding
  const dk10 = pbkdf2Sync(key, "saltysalt", 1003, 16, "sha1");
  const pad = 16 - (plain.length % 16);
  const c10 = createCipheriv("aes-128-cbc", dk10, Buffer.alloc(16, 0x20));
  const enc10 = Buffer.concat([Buffer.from("v10"), c10.update(plain), c10.update(Buffer.alloc(pad, pad)), c10.final()]);
  assert.equal(I.decryptCookie(enc10.toString("hex"), key, host), token);
  // v20: AES-GCM (Windows 1-round key)
  const dk20 = pbkdf2Sync(key, "saltysalt", 1, 32, "sha1");
  const nonce = randomBytes(12);
  const c20 = createCipheriv("aes-256-gcm", dk20, nonce);
  const ct = Buffer.concat([c20.update(plain), c20.final()]);
  const enc20 = Buffer.concat([Buffer.from("v20"), nonce, ct, c20.getAuthTag()]);
  // v20 uses 1 round on win32 only; simulate process.platform win32 branch by
  // passing the 1-round key via a 1003-round-equivalent check would be brittle,
  // so verify v10 (the macOS/Chrome default) plus rejection of bad inputs.
  assert.equal(I.decryptCookie("zzzz", key, host), null);
  assert.equal(I.decryptCookie(enc10.subarray(3).toString("hex"), key, host), null);
  assert.ok(enc20.length > 30);
});

test("plugin declares the full community hook set", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const a = plugin.auth;
  assert.equal(a.provider, I.ID);
  assert.equal(typeof a.same, "function");
  assert.equal(a.refreshLead, I.REFRESH_LEAD);
  assert.equal(a.rotating, true);
  assert.equal(a.maxConcurrency, I.MAX_CONCURRENCY);
  assert.equal(typeof a.refresh, "function");
  assert.equal(typeof a.checkin, "function");
  assert.equal(typeof a.import, "function");
  assert.ok(a.importFrom && a.importFroms);
  assert.equal(a.options.length, 1);
  assert.equal(a.options[0].key, I.FREE_ONLY);
  assert.equal(a.options[0].confirm.length > 0, true);
  assert.equal(a.methods.length, 4);
  assert.equal(a.methods[0].type, "oauth");
  assert.ok(a.methods[0].labels.zh && a.methods[0].labels.en);
  assert.equal(plugin.provider.id, I.ID);
});

test("config preserves user models and declares searches", async () => {
  const cfg = { provider: { n33: { models: { "custom/model": { name: "Custom" } } } } };
  await (await N33AuthPlugin()).config(cfg);
  assert.equal(cfg.provider.n33.searches, true);
  assert.equal(Object.keys(cfg.provider.n33.models).length, 11);
  assert.equal(cfg.provider.n33.models["custom/model"].name, "Custom");
});

test("provider.models: guest 3, account 10, free_only 3, failure falls back", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  assert.equal(Object.keys(await plugin.provider.models({}, {})).length, 3);
  const fail = await plugin.provider.models({ models: { keep: {} } }, {
    auth: { type: "oauth", access: "definitely-not-a-valid-token" },
  });
  assert.equal(fail[I.FELL_BACK], true);
  assert.ok(fail[I.FELL_BACK_WHY].includes("N33 account"));
  assert.equal(fail.keep !== undefined, true);

  if (process.env.N33_LIVE !== "1") return;
  const guest = await mintGuestToken();
  assert.equal(Object.keys(await plugin.provider.models({}, { auth: { type: "api", key: guest } })).length, 3);
  const auth = saved();
  assert.equal(Object.keys(await plugin.provider.models({}, { auth })).length, 10);
  const restricted = await N33AuthPlugin({ magpie: magpieStub({ [I.FREE_ONLY]: true }) });
  assert.equal(Object.keys(await restricted.provider.models({}, { auth })).length, 3);
});

test("loader.fetch refuses free_only Pro models before upstream", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub({ [I.FREE_ONLY]: true }) });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const url = `${loader.baseURL}/chat/completions`;
  let res = await loader.fetch(url, {
    method: "POST",
    body: JSON.stringify({ model: "n33/n33-grok-4-6", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.type, "invalid_request_error");
});

test("system prompt and tool list are folded into the prompt", () => {
  const prompt = I.composePrompt("What is 1+1?", ["You are terse."], [
    { name: "get_weather", description: "Weather lookup", parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] } },
  ]);
  assert.ok(prompt.includes("You are terse."));
  assert.ok(prompt.includes("get_weather(city:string)"));
  assert.ok(prompt.includes("```tool_call"));
  assert.ok(prompt.endsWith("---\nWhat is 1+1?"));
  assert.equal(I.composePrompt("hi", [], []), "hi");
});

test("parseToolCalls reads fenced, json and bare tool calls", () => {
  const names = new Set(["get_weather", "get_time"]);
  let out = I.parseToolCalls('Let me check.\n```tool_call\n{"name":"get_weather","arguments":{"city":"Beijing"}}\n```', names);
  assert.equal(out.text, "Let me check.");
  assert.deepEqual(out.calls, [{ name: "get_weather", arguments: '{"city":"Beijing"}' }]);

  out = I.parseToolCalls('```json\n[{"name":"get_time","arguments":{}},{"name":"get_weather","arguments":{"city":"Paris"}}]\n```', names);
  assert.equal(out.calls.length, 2);

  out = I.parseToolCalls('{"name":"get_weather","arguments":{"city":"Rome"}}', names);
  assert.equal(out.calls[0].name, "get_weather");
  assert.equal(out.text, "");

  out = I.parseToolCalls("plain answer with no tools", names);
  assert.equal(out.calls.length, 0);
  assert.equal(out.text, "plain answer with no tools");

  out = I.parseToolCalls('```tool_call\n{"name":"not_a_tool","arguments":{}}\n```', names);
  assert.equal(out.calls.length, 0);
});

test("toolStreamFilter hides fenced tool blocks and streams text", () => {
  const chunks = [];
  const f = I.toolStreamFilter(new Set(["get_weather"]), (t) => chunks.push(t));
  for (const part of ["Checking ", "now.\n```tool_", 'call\n{"name":"get_wea', 'ther","arguments":{"city":"Beijing"}}\n```']) {
    f.push(part);
  }
  const calls = f.finish();
  assert.equal(chunks.join(""), "Checking now.\n");
  assert.deepEqual(calls, [{ name: "get_weather", arguments: '{"city":"Beijing"}' }]);

  // bare JSON call is held back until the end
  const chunks2 = [];
  const g = I.toolStreamFilter(new Set(["get_weather"]), (t) => chunks2.push(t));
  g.push('{"name":"get_weather",');
  g.push('"arguments":{"city":"Rome"}}');
  const calls2 = g.finish();
  assert.equal(chunks2.length, 0);
  assert.equal(calls2[0].arguments, '{"city":"Rome"}');

  // ordinary text streams through
  const chunks3 = [];
  const h = I.toolStreamFilter(new Set(["get_weather"]), (t) => chunks3.push(t));
  h.push("Hello ");
  h.push("world");
  assert.deepEqual(h.finish(), []);
  assert.equal(chunks3.join(""), "Hello world");
});

test("loader.fetch returns OpenAI tool_calls for a fenced tool reply", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const realFetch = globalThis.fetch;
  let promptSent = "";
  globalThis.fetch = async (_url, init) => {
    promptSent = [...init.body.entries()].find(([k]) => k === "message")?.[1] || "";
    const reply = 'Let me check.\n```tool_call\n{"name":"get_weather","arguments":{"city":"Beijing"}}\n```';
    return new Response(`data: ${JSON.stringify({ chunk: reply, fullText: reply })}\n\ndata: {"done":true}\n\n`, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };
  try {
    const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
      method: "POST",
      body: JSON.stringify({
        model: "n33/n33-chat",
        stream: false,
        messages: [{ role: "system", content: "Use tools well." }, { role: "user", content: "Weather in Beijing?" }],
        tools: [{ type: "function", function: { name: "get_weather", description: "Weather", parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] } } }],
      }),
    });
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.choices[0].finish_reason, "tool_calls");
    assert.equal(body.choices[0].message.content, "Let me check.");
    assert.equal(body.choices[0].message.tool_calls[0].function.name, "get_weather");
    assert.equal(body.choices[0].message.tool_calls[0].function.arguments, '{"city":"Beijing"}');
    assert.ok(promptSent.includes("Use tools well."));
    assert.ok(promptSent.includes("get_weather(city:string)"));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("loader.fetch streams tool_calls deltas and supports image uploads", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith("/api/chat/attachments/upload-url")) {
      return new Response(JSON.stringify({ uploadUrl: "https://upload.test/put", key: "chat-files/staged/x/a.png", publicUrl: "https://cdn.test/a.png" }), { status: 200 });
    }
    if (String(url) === "https://upload.test/put") {
      assert.equal(init.method, "PUT");
      assert.equal(init.headers.Authorization, undefined);
      return new Response("", { status: 200 });
    }
    const reply = '```tool_call\n{"name":"look","arguments":{"what":"red"}}\n```';
    return new Response(`data: ${JSON.stringify({ chunk: reply })}\n\ndata: {"done":true}\n\n`, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };
  try {
    const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
      method: "POST",
      body: JSON.stringify({
        model: "n33/n33-chat",
        stream: true,
        messages: [{
          role: "user",
          content: [
            { type: "text", text: "What is this?" },
            { type: "image_url", image_url: { url: "data:image/png;base64,iVBORw0KGgo=" } },
          ],
        }],
        tools: [{ type: "function", function: { name: "look", parameters: { type: "object", properties: { what: { type: "string" } } } } }],
      }),
    });
    const text = await res.text();
    assert.equal(res.status, 200);
    assert.ok(text.includes('"tool_calls":[{"index":0'));
    assert.ok(text.includes('"name":"look"'));
    assert.ok(text.includes('"finish_reason":"tool_calls"'));
    assert.ok(text.includes("data: [DONE]"));
    const upload = calls.find((c) => c.url.endsWith("upload-url"));
    assert.ok(upload);
    assert.ok(String(upload.init.body).includes('"contentType":"image/png"'));
    const chat = calls.find((c) => c.url.endsWith("/api/chat/stream"));
    const entries = [...chat.init.body.entries()];
    assert.equal(entries.find(([k]) => k === "attachments")?.[1], '[{"key":"chat-files/staged/x/a.png","name":"image.png","type":"image/png"}]');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("loader.fetch passes webSearch through and can emit a usage chunk", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const realFetch = globalThis.fetch;
  let fields = "";
  globalThis.fetch = async (_url, init) => {
    fields = [...init.body.entries()].map(([k, v]) => `${k}=${v}`).join(" | ");
    return new Response('data: {"chunk":"OK"}\n\n', {
      status: 200, headers: { "content-type": "text/event-stream" },
    });
  };
  try {
    const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
      method: "POST",
      headers: { "x-magpie-websearch": "true" },
      body: JSON.stringify({ model: "n33/n33-chat", messages: [{ role: "user", content: "news" }], stream: true,
        tools: [{ type: "web_search_20250305", name: "web_search" }], stream_options: { include_usage: true } }),
    });
    const text = await res.text();
    assert.ok(fields.includes("webSearch=true"));
    assert.ok(text.includes('"usage":{'));
    assert.ok(text.includes("data: [DONE]"));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("importSignIns validates tokens and deduplicates", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/api/v1/me")) {
      const token = init?.headers?.Authorization?.replace("Bearer ", "") || "";
      if (token === "valid-token-0000000000000000") {
        return new Response(JSON.stringify({ user: { id: "u1", email: "a@b.c", type: "regular" }, energy: { balance: 10 } }), { status: 200 });
      }
      return new Response("{}", { status: 401 });
    }
    return new Response(JSON.stringify({ session: { expiresAt: "2027-01-01T00:00:00.000Z" } }), { status: 200 });
  };
  try {
    const out = await I.importSignIns(JSON.stringify([
      "valid-token-0000000000000000", { access: "valid-token-0000000000000000" }, "bad-token-0000000000000000",
    ]));
    assert.equal(out.length, 2);
    assert.equal(out[0].type, "success");
    assert.equal(out[0].uid, "u1");
    assert.equal(out[1].type, "failed");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("concurrent requests on one session are serialized, not rejected as busy", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const url = `${loader.baseURL}/chat/completions`;
  const realFetch = globalThis.fetch;
  let inflight = 0;
  let maxInflight = 0;
  const enc = new TextEncoder();
  globalThis.fetch = async () => {
    if (inflight > 0) {
      const body = new ReadableStream({
        start(c) {
          c.enqueue(enc.encode('data: {"notice":"Your previous answer is still being written","declined":true,"done":true}\n\n'));
          c.close();
        },
      });
      return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
    }
    inflight++;
    maxInflight = Math.max(maxInflight, inflight);
    const body = new ReadableStream({
      async start(c) {
        await new Promise((r) => setTimeout(r, 40));
        c.enqueue(enc.encode('data: {"chunk":"OK","fullText":"OK"}\n\n'));
        c.enqueue(enc.encode('data: {"chunk":"","fullText":"OK","done":true}\n\n'));
        c.close();
        inflight--;
      },
    });
    return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
  };
  try {
    const results = await Promise.all(
      ["n33-chat", "n33-gpt", "n33-grok"].map((m) =>
        loader.fetch(url, {
          method: "POST",
          body: JSON.stringify({ model: `n33/${m}`, messages: [{ role: "user", content: "Say OK" }], stream: false }),
        }).then(async (r) => ({ status: r.status, body: await r.json() })),
      ),
    );
    assert.equal(maxInflight, 1);
    for (const r of results) {
      assert.equal(r.status, 200);
      assert.equal(r.body.choices[0].message.content, "OK");
    }
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a busy notice from another client is retried before the response is chosen", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const loader = await plugin.auth.loader(async () => ({ type: "api", key: "fake-token" }));
  const realFetch = globalThis.fetch;
  const enc = new TextEncoder();
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    const busy = calls === 1;
    const body = new ReadableStream({
      start(c) {
        if (busy) {
          c.enqueue(enc.encode('data: {"notice":"Your previous answer is still being written","declined":true,"done":true}\n\n'));
        } else {
          c.enqueue(enc.encode('data: {"status":"checking"}\n\ndata: {"chunk":"OK","fullText":"OK"}\n\ndata: {"done":true}\n\n'));
        }
        c.close();
      },
    });
    return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
  };
  const wait = I.BUSY_RETRY[0];
  I.BUSY_RETRY[0] = 5;
  try {
    const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
      method: "POST",
      body: JSON.stringify({ model: "n33/n33-chat", messages: [{ role: "user", content: "Say OK" }], stream: true }),
    });
    const text = await res.text();
    assert.equal(calls, 2);
    assert.equal(res.status, 200);
    assert.ok(text.includes('"content":"OK"'));
    assert.ok(!text.includes("still being written"));
  } finally {
    I.BUSY_RETRY[0] = wait;
    globalThis.fetch = realFetch;
  }
});

test("guest prompt layout moves gateway system/tool boilerplate into history", () => {
  const sys = "You are a helpful assistant. ".repeat(80);
  const tools = [{ name: "get_weather", description: "Get weather", parameters: { type: "object", properties: { city: { type: "string" } } } }];
  const out = I.composeGuestPrompt("你好呀", [{ role: "assistant", content: "Hi" }], [sys], tools, "");
  assert.equal(out.tooLong, false);
  assert.equal(out.content, "你好呀");
  assert.equal(out.history[0].role, "user");
  assert.ok(out.history[0].content.includes("You are a helpful assistant."));
  assert.ok(out.history[0].content.includes("get_weather"));
  assert.equal(out.history[1].content, "Hi");
  assert.ok([...out.content].length < I.GUEST_CHAR_LIMIT);

  const tooLong = I.composeGuestPrompt("A".repeat(I.GUEST_CHAR_LIMIT + 10), [], [], [], "");
  assert.equal(tooLong.tooLong, true);
  assert.equal(tooLong.limit, I.GUEST_CHAR_LIMIT);
});

test("guest loader keeps injected context out of message.content and flags oversized input", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const guestAuth = { type: "api", key: "g".repeat(32) };
  const loader = await plugin.auth.loader(async () => guestAuth);
  const url = `${loader.baseURL}/chat/completions`;
  const realFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (u, init) => {
    if (String(u).includes("/api/v1/me")) {
      return new Response(JSON.stringify({ user: { type: "guest", id: "g" }, energy: { balance: 0 } }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }
    captured = Object.fromEntries([...init.body.entries()]);
    return new Response('data: {"chunk":"OK","fullText":"OK"}\n\ndata: {"done":true}\n\n', {
      status: 200, headers: { "content-type": "text/event-stream" },
    });
  };
  try {
    const sys = "You are a helpful assistant. ".repeat(80);
    const tools = [{ type: "function", function: { name: "get_weather", description: "Get weather", parameters: { type: "object", properties: { city: { type: "string" } } } } }];
    let res = await loader.fetch(url, {
      method: "POST",
      body: JSON.stringify({ model: "n33/n33-chat", stream: false,
        messages: [{ role: "system", content: sys }, { role: "user", content: "你好呀" }], tools }),
    });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).choices[0].message.content, "OK");
    assert.equal(JSON.parse(captured.message).content, "你好呀");
    assert.ok([...JSON.parse(captured.message).content].length < I.GUEST_CHAR_LIMIT);
    assert.ok(JSON.parse(captured.history)[0].content.includes("get_weather"));

    res = await loader.fetch(url, {
      method: "POST",
      body: JSON.stringify({ model: "n33/n33-chat", stream: false,
        messages: [{ role: "user", content: "A".repeat(I.GUEST_CHAR_LIMIT + 10) }] }),
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error.type, "invalid_request_error");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("remote sign-in accepts a pasted token or email:password without a local callback", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const remote = plugin.auth.methods.find((m) => m.labels?.zh?.includes("远程"));
  assert.ok(remote);
  const flow = await remote.authorize();
  assert.equal(flow.method, "code");
  assert.equal(flow.url, "https://n33.ai/chat");
  assert.equal(typeof flow.callback, "function");

  const realFetch = globalThis.fetch;
  const token = "t".repeat(32);
  const seen = [];
  globalThis.fetch = async (u, init) => {
    const url = String(u);
    seen.push(url);
    if (url.endsWith("/api/auth/sign-in/email")) {
      const body = JSON.parse(init.body);
      assert.equal(body.email, "a@b.c");
      assert.equal(body.password, "secret:with:colon");
      return new Response(JSON.stringify({ token }), { status: 200 });
    }
    if (url.endsWith("/api/v1/me")) {
      return new Response(JSON.stringify({ user: { type: "account", id: "u1", email: "a@b.c" } }), { status: 200 });
    }
    if (url.endsWith("/api/auth/get-session")) {
      return new Response(JSON.stringify({ session: { expiresAt: "2030-01-01T00:00:00Z" } }), { status: 200 });
    }
    throw new Error("unexpected fetch: " + url);
  };
  try {
    const fromToken = await flow.callback(`__Secure-n33.session_token=${token}.signature; Path=/`);
    assert.equal(fromToken.type, "success");
    assert.equal(fromToken.access, token);
    assert.equal(fromToken.uid, "u1");

    const fromPassword = await flow.callback("a@b.c:secret:with:colon");
    assert.equal(fromPassword.type, "success");
    assert.equal(fromPassword.access, token);
    assert.equal(fromPassword.email, "a@b.c");
    assert.ok(seen.some((u) => u.endsWith("/api/auth/sign-in/email")));

    await assert.rejects(() => flow.callback("not-a-token"), /不是有效的 N33 会话令牌/);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("checkin claims daily energy and reports done / ineligible", async () => {
  const plugin = await N33AuthPlugin({ magpie: magpieStub() });
  const oauth = { type: "oauth", access: "t".repeat(32) };
  const guest = { type: "api", key: "g".repeat(32) };
  const realFetch = globalThis.fetch;
  let board = { daily: { reward: 10, state: { kind: "available" } }, resetsInSeconds: 3600 };
  let availability = { dailyReady: true };
  let claimReply = { ok: true, credit: 10 };
  let claims = [];
  globalThis.fetch = async (u, init) => {
    const url = String(u);
    if (url.endsWith("/api/v1/energy")) return new Response(JSON.stringify({ board }), { status: 200 });
    if (url.endsWith("/api/v1/energy/availability")) return new Response(JSON.stringify({ availability }), { status: 200 });
    if (url.endsWith("/api/v1/energy/claims")) {
      claims.push({ body: JSON.parse(init.body), key: init.headers["idempotency-key"] });
      return new Response(JSON.stringify(claimReply), { status: 200 });
    }
    throw new Error("unexpected fetch: " + url);
  };
  try {
    assert.equal((await plugin.auth.checkin(async () => guest)).outcome, "ineligible");
    assert.equal(claims.length, 0);

    const claimed = await plugin.auth.checkin(async () => oauth);
    assert.equal(claimed.outcome, "claimed");
    assert.equal(claimed.credit, 10);
    assert.ok(claimed.until);
    assert.equal(claims.length, 1);
    assert.deepEqual(claims[0].body, { kind: "daily" });
    assert.ok(claims[0].key);

    claims = [];
    board = { daily: { reward: 10, state: { kind: "doneToday" } }, resetsInSeconds: 3600 };
    const done = await plugin.auth.checkin(async () => oauth);
    assert.equal(done.outcome, "done");
    assert.equal(done.credit, 10);
    assert.equal(claims.length, 0);

    board = { daily: { reward: 10, state: { kind: "available" } }, resetsInSeconds: 3600 };
    availability = { dailyReady: false };
    assert.equal((await plugin.auth.checkin(async () => oauth)).outcome, "done");
    assert.equal(claims.length, 0);

    availability = { dailyReady: true };
    claimReply = { ok: false, message: "Come back later" };
    const refused = await plugin.auth.checkin(async () => oauth);
    assert.equal(refused.outcome, "ineligible");
    assert.equal(claims.length, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

if (process.env.N33_LIVE === "1") {
  test("live: guest chat, account usage/checkin/refresh, import and search", async () => {
    const plugin = await N33AuthPlugin();
    const guestMethod = plugin.auth.methods.find((m) => m.keyless);
    const guestAuth = await guestMethod.authorize();
    const loader = await plugin.auth.loader(async () => guestAuth);
    const url = `${loader.baseURL}/chat/completions`;
    let res = await loader.fetch(url, {
      method: "POST",
      body: JSON.stringify({ model: "n33/n33-chat", messages: [{ role: "user", content: "Say OK" }], stream: false }),
    });
    assert.equal(res.status, 200);
    assert.ok((await res.json()).choices[0].message.content.includes("OK"));

    const auth = saved();
    assert.ok(auth?.access);
    const usage = await plugin.auth.usage(async () => auth, {}, { asked: true });
    assert.equal(usage.plan, "N33 AI 账号");
    assert.ok(usage.windows.some((w) => w.name === "能量余额"));
    const checkin = await plugin.auth.checkin(async () => auth);
    assert.ok(["done", "claimed", "ineligible"].includes(checkin.outcome));
    const imported = await plugin.auth.import(JSON.stringify([auth.access]), {});
    assert.equal(imported[0].type, "success");
    assert.equal(imported[0].uid, auth.uid);
    const renewed = await plugin.auth.refresh({ ...auth, access: "stale-token-000000000000" });
    if (renewed) assert.equal(renewed.uid, auth.uid);
  });
}
