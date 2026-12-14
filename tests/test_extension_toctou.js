const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const hookCode = fs.readFileSync(
  path.join(__dirname, "..", "extension", "network_hook.js"),
  "utf8"
);

const RAW_SECRET = "xK9#mP2$vL8@qR5!wZ3&nT7";
const MASK_TOKEN = "{{CIPHER_HIGH_ENTROPY_SECRET_1}}";

function createBrowserSandbox(options = {}) {
  const outboundFetchCalls = [];
  const outboundXhrCalls = [];
  const msgListeners = new Set();

  class MockHeaders {
    constructor(init) {
      this._map = new Map();
      if (init instanceof MockHeaders) {
        for (const [k, v] of init._map.entries()) this._map.set(k, v);
      } else if (init && typeof init === "object") {
        for (const [k, v] of Object.entries(init)) {
          this._map.set(String(k).toLowerCase(), String(v));
        }
      }
    }
    get(name) { return this._map.get(String(name).toLowerCase()) || null; }
    set(name, val) { this._map.set(String(name).toLowerCase(), String(val)); }
    has(name) { return this._map.has(String(name).toLowerCase()); }
    delete(name) { this._map.delete(String(name).toLowerCase()); }
    entries() { return this._map.entries(); }
  }

  class MockRequest {
    constructor(url, init = {}) {
      this.url = url;
      this.method = (init.method || "GET").toUpperCase();
      this.headers = new MockHeaders(init.headers);
      this._body = init.body || "";
      this.credentials = init.credentials || "same-origin";
      this.mode = init.mode || "cors";
      this.cache = init.cache || "default";
      this.redirect = init.redirect || "follow";
      this.referrer = init.referrer || "about:client";
    }
    clone() { return new MockRequest(this.url, { method: this.method, headers: this.headers, body: this._body }); }
    async text() { return String(this._body); }
  }

  function origFetch(input, init = {}) {
    const url = typeof input === "string" ? input : input.url;
    const body = typeof input === "string" ? init.body : input._body;
    const headers = typeof input === "string" ? init.headers : Object.fromEntries(input.headers.entries());
    outboundFetchCalls.push({ url, body: String(body || ""), headers, at: Date.now() });
    return Promise.resolve({ ok: true, status: 200 });
  }

  class MockXMLHttpRequest {
    constructor() {
      this._listeners = {};
      this.headers = {};
    }
    open(method, url, asyncFlag = true) {
      this._openMethod = method;
      this._openUrl = url;
      this._openAsync = asyncFlag;
    }
    setRequestHeader(k, v) {
      this.headers[String(k).toLowerCase()] = String(v);
    }
    addEventListener(type, fn) {
      (this._listeners[type] = this._listeners[type] || []).push(fn);
    }
    dispatchEvent(evt) {
      const list = this._listeners[evt.type] || [];
      for (const fn of list) fn.call(this, evt);
    }
    send(body) {
      outboundXhrCalls.push({
        method: this._openMethod,
        url: this._openUrl,
        body: String(body || ""),
        headers: { ...this.headers },
        at: Date.now(),
      });
    }
  }

  const windowObj = {
    fetch: origFetch,
    addEventListener(type, fn) {
      if (type === "message") msgListeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "message") msgListeners.delete(fn);
    },
    postMessage(data) {
      // Dispatch to local listeners synchronously/next tick
      setImmediate(() => {
        for (const fn of Array.from(msgListeners)) {
          fn({ source: windowObj, data });
        }
      });
    },
  };

  if (options.timeoutMs) {
    windowObj.__CG_SANITIZE_TIMEOUT_MS__ = options.timeoutMs;
  }

  const sandbox = {
    window: windowObj,
    XMLHttpRequest: MockXMLHttpRequest,
    Headers: MockHeaders,
    Request: MockRequest,
    URLSearchParams,
    TextDecoder,
    Event: class MockEvent { constructor(type) { this.type = type; } },
    Promise,
    Error,
    setTimeout,
    clearTimeout,
    console,
  };
  sandbox.self = windowObj;

  // Simulated ISOLATED-world IPC bridge listener
  windowObj.addEventListener("message", (event) => {
    const d = event.data;
    if (!d || d.source !== "CIPHERGATEWAY_MAIN" || d.type !== "CG_NET_SANITIZE_REQ") return;
    const delayMs = options.delayMs ?? 150;
    const mode = options.mode || "mask";

    setTimeout(() => {
      if (mode === "error") {
        windowObj.postMessage({
          source: "CIPHERGATEWAY_ISOLATED",
          type: "CG_NET_SANITIZE_RES",
          reqId: d.reqId,
          ok: false,
          blocked: true,
          status: 403,
          reason: "Simulated Entropy Scanner Crash",
        });
        return;
      }
      if (mode === "null") {
        windowObj.postMessage({
          source: "CIPHERGATEWAY_ISOLATED",
          type: "CG_NET_SANITIZE_RES",
          reqId: d.reqId,
          ok: true,
          sanitizedPayload: null,
        });
        return;
      }
      const clean = String(d.payload || "").split(RAW_SECRET).join(MASK_TOKEN);
      windowObj.postMessage({
        source: "CIPHERGATEWAY_ISOLATED",
        type: "CG_NET_SANITIZE_RES",
        reqId: d.reqId,
        ok: true,
        sanitizedPayload: clean,
        maskedCount: d.payload.includes(RAW_SECRET) ? 1 : 0,
      });
    }, delayMs);
  });

  vm.runInNewContext(hookCode, sandbox);
  return { sandbox, outboundFetchCalls, outboundXhrCalls };
}

async function runTests() {
  // 1. TOCTOU fetch verification under 150ms sanitization delay
  {
    const { sandbox, outboundFetchCalls } = createBrowserSandbox({ delayMs: 150, mode: "mask" });
    const t0 = Date.now();
    let earlyChecked = false;
    setTimeout(() => {
      earlyChecked = true;
      assert.strictEqual(
        outboundFetchCalls.length,
        0,
        "TOCTOU LEAK: fetch fired before 150ms sanitization completed!"
      );
    }, 50);

    await sandbox.window.fetch("https://chatgpt.com/backend-api/conversation", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": "999" },
      body: JSON.stringify({ prompt: `Deploy key ${RAW_SECRET}` }),
    });

    const elapsed = Date.now() - t0;
    assert.strictEqual(earlyChecked, true);
    assert(elapsed >= 135, `Expected >=135ms delay before fetch dispatch, got ${elapsed}ms`);
    assert.strictEqual(outboundFetchCalls.length, 1);
    const sent = outboundFetchCalls[0];
    assert(!sent.body.includes(RAW_SECRET), "LEAK: raw high-entropy secret reached outbound fetch!");
    assert(sent.body.includes(MASK_TOKEN), "Missing expected {{CIPHER_HIGH_ENTROPY_SECRET_1}} token in outbound fetch");
    assert(!("content-length" in (sent.headers || {})) && !("Content-Length" in (sent.headers || {})),
      "Stale Content-Length header must be stripped on fetch");
  }

  // 2. TOCTOU XHR verification under 150ms sanitization delay
  {
    const { sandbox, outboundXhrCalls } = createBrowserSandbox({ delayMs: 150, mode: "mask" });
    const xhr = new sandbox.XMLHttpRequest();
    const t0 = Date.now();
    xhr.open("POST", "https://gemini.google.com/batchexecute", true);
    xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
    xhr.setRequestHeader("Content-Length", "999");
    xhr.send(`f.req=Check token ${RAW_SECRET}`);

    assert.strictEqual(outboundXhrCalls.length, 0, "TOCTOU LEAK: XHR.send fired synchronously before sanitization!");
    await new Promise((r) => setTimeout(r, 210));
    assert.strictEqual(outboundXhrCalls.length, 1);
    const sentXhr = outboundXhrCalls[0];
    assert(sentXhr.at - t0 >= 135, "XHR fired earlier than 150ms sanitization delay");
    assert(!sentXhr.body.includes(RAW_SECRET), "LEAK: raw secret reached outbound XHR!");
    assert(sentXhr.body.includes(MASK_TOKEN), "Missing {{CIPHER_HIGH_ENTROPY_SECRET_1}} in outbound XHR");
  }

  // 3. Strict Fail-Closed verification on Error, Null response, and Timeout
  for (const cfg of [
    { name: "error", delayMs: 20, mode: "error" },
    { name: "null", delayMs: 20, mode: "null" },
    { name: "timeout", delayMs: 160, timeoutMs: 50, mode: "mask" },
  ]) {
    const { sandbox, outboundFetchCalls, outboundXhrCalls } = createBrowserSandbox(cfg);

    let fetchThrew = false;
    try {
      await sandbox.window.fetch("https://claude.ai/api/append_message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: `Secret: ${RAW_SECRET}` }),
      });
    } catch (err) {
      fetchThrew = true;
      assert(err.message.includes("403 Blocked by CipherGateway"), `Unexpected error: ${err.message}`);
    }
    assert.strictEqual(fetchThrew, true, `Fail-open detected for fetch mode=${cfg.name}`);
    assert.strictEqual(outboundFetchCalls.length, 0, `Outbound fetch leaked in mode=${cfg.name}`);

    const xhr = new sandbox.XMLHttpRequest();
    let xhrErrored = false;
    xhr.onerror = () => { xhrErrored = true; };
    xhr.open("POST", "https://claude.ai/api/append_message", true);
    xhr.send(JSON.stringify({ prompt: RAW_SECRET }));
    await new Promise((r) => setTimeout(r, 200));
    assert.strictEqual(xhrErrored, true, `XHR did not trigger fail-closed error in mode=${cfg.name}`);
    assert.strictEqual(outboundXhrCalls.length, 0, `Outbound XHR leaked in mode=${cfg.name}`);
  }

  // 4. Synchronous XHR Fail-Closed block
  {
    const { sandbox, outboundXhrCalls } = createBrowserSandbox({ delayMs: 10, mode: "mask" });
    const xhr = new sandbox.XMLHttpRequest();
    xhr.open("POST", "https://chatgpt.com/sync", false);
    assert.throws(() => xhr.send(RAW_SECRET), /403 Blocked by CipherGateway/);
    assert.strictEqual(outboundXhrCalls.length, 0);
  }

  console.log("EXTENSION_TOCTOU_FAIL_CLOSED_ALL_PASS");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
