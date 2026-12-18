// CipherGateway MAIN-World Synchronous Network-Layer Hook (Manifest V3 - document_start)
// Intercepts window.fetch and XMLHttpRequest BEFORE page scripts can capture references,
// eliminating TOCTOU races between DOM events and framework network dispatch.

(function () {
  "use strict";

  if (window.__CIPHERGATEWAY_NET_HOOK__) return;
  window.__CIPHERGATEWAY_NET_HOOK__ = true;

  const ORIG_FETCH = typeof window.fetch === "function" ? window.fetch.bind(window) : null;
  const XHRProto = typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype : null;
  const ORIG_XHR_OPEN = XHRProto ? XHRProto.open : null;
  const ORIG_XHR_SEND = XHRProto ? XHRProto.send : null;
  const ORIG_XHR_SET_HEADER = XHRProto ? XHRProto.setRequestHeader : null;

  let reqSeq = 0;

  function getSanitizeTimeoutMs() {
    if (typeof window.__CG_SANITIZE_TIMEOUT_MS__ === "number" && window.__CG_SANITIZE_TIMEOUT_MS__ > 0) {
      return window.__CG_SANITIZE_TIMEOUT_MS__;
    }
    return 4500;
  }

  function isLocalLoopbackUrl(urlStr) {
    const low = String(urlStr || "").toLowerCase();
    return low.startsWith("http://127.0.0.1:8000") || low.startsWith("http://localhost:8000");
  }

  const SKIP_TEXT_URL_FRAGMENTS = [
    "play.google.com",
    "ogs.google.com",
    "waa-pa.clients6.google.com",
    "content-push.googleapis.com",
    "push.clients6.google.com",
    "accounts.google.com",
    "signaler-pa.clients6.google.com",
    "jserror",
    "/log?",
    "/log/",
    "/analytics",
    "/telemetry",
    "/sentry",
    "/collect",
    "/metrics",
    "/stats",
    "/ces/"
  ];

  function shouldSkipTextInterceptionUrl(urlStr) {
    const low = String(urlStr || "").toLowerCase();
    return SKIP_TEXT_URL_FRAGMENTS.some((frag) => low.includes(frag));
  }

  function shouldInterceptRequest(method, urlStr) {
    const m = String(method || "GET").toUpperCase();
    if (m !== "POST" && m !== "PUT" && m !== "PATCH") return false;
    if (isLocalLoopbackUrl(urlStr)) return false;
    return true;
  }

  function requestBridgeSanitization(rawBody, meta) {
    return new Promise((resolve, reject) => {
      const reqId = `cg_net_${Date.now()}_${++reqSeq}`;
      const timeoutMs = getSanitizeTimeoutMs();
      let settled = false;

      const finishReject = (reason) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        reject(new Error(`HTTP 403 Blocked by CipherGateway: ${reason}`));
      };

      const finishResolve = (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        resolve(val);
      };

      function onMessage(event) {
        if (event.source !== window) return;
        const data = event.data;
        if (!data || data.source !== "CIPHERGATEWAY_ISOLATED" || data.type !== "CG_NET_SANITIZE_RES") return;
        if (data.reqId !== reqId) return;

        if (data.bypass === true) {
          finishResolve({ sanitizedPayload: rawBody, maskedCount: 0, bypass: true });
          return;
        }
        if (data.ok !== true || typeof data.sanitizedPayload !== "string") {
          finishReject(data.reason || "Sanitization failed or returned empty payload");
          return;
        }
        finishResolve({
          sanitizedPayload: data.sanitizedPayload,
          maskedCount: Number(data.maskedCount || 0),
          bypass: false
        });
      }

      const timer = setTimeout(() => {
        finishReject(`Sanitization timed out after ${timeoutMs}ms (Fail-Closed)`);
      }, timeoutMs);

      try {
        window.addEventListener("message", onMessage);
        window.postMessage(
          {
            source: "CIPHERGATEWAY_MAIN",
            type: "CG_NET_SANITIZE_REQ",
            reqId,
            payload: rawBody,
            meta
          },
          "*"
        );
      } catch (err) {
        finishReject(err && err.message ? err.message : "IPC bridge dispatch error");
      }
    });
  }

  function extractHeader(headersObj, nameLower) {
    if (!headersObj) return "";
    if (typeof headersObj.get === "function") {
      return headersObj.get(nameLower) || headersObj.get("Content-Type") || "";
    }
    if (Array.isArray(headersObj)) {
      for (const pair of headersObj) {
        if (Array.isArray(pair) && String(pair[0] || "").toLowerCase() === nameLower) {
          return String(pair[1] || "");
        }
      }
      return "";
    }
    if (typeof headersObj === "object") {
      for (const [k, v] of Object.entries(headersObj)) {
        if (k.toLowerCase() === nameLower) return String(v || "");
      }
    }
    return "";
  }

  function stripContentLengthHeader(headersInit) {
    if (!headersInit) return headersInit;
    if (typeof Headers !== "undefined" && headersInit instanceof Headers) {
      const next = new Headers(headersInit);
      next.delete("content-length");
      return next;
    }
    if (Array.isArray(headersInit)) {
      return headersInit.filter(([k]) => String(k || "").toLowerCase() !== "content-length");
    }
    if (typeof headersInit === "object") {
      const copy = {};
      for (const [k, v] of Object.entries(headersInit)) {
        if (k.toLowerCase() !== "content-length") {
          copy[k] = v;
        }
      }
      return copy;
    }
    return headersInit;
  }

  function decodeBufferBody(buf, contentType) {
    const ct = String(contentType || "").toLowerCase();
    if (ct && !ct.includes("json") && !ct.includes("text") && !ct.includes("x-www-form-urlencoded") && !ct.includes("javascript")) {
      return null;
    }
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(buf);
    } catch {
      return null;
    }
  }

  async function extractFetchBodyText(input, init) {
    const rawBody = init && init.body !== undefined ? init.body : null;
    const headersSrc = (init && init.headers) || (input && typeof input === "object" && input.headers) || null;
    const contentType = extractHeader(headersSrc, "content-type");

    if (typeof rawBody === "string") {
      return { text: rawBody, fromRequest: false, contentType };
    }
    if (typeof URLSearchParams !== "undefined" && rawBody instanceof URLSearchParams) {
      return { text: rawBody.toString(), fromRequest: false, contentType: contentType || "application/x-www-form-urlencoded" };
    }
    if (rawBody && (rawBody instanceof ArrayBuffer || ArrayBuffer.isView(rawBody))) {
      const decoded = decodeBufferBody(rawBody, contentType);
      return decoded !== null ? { text: decoded, fromRequest: false, contentType } : null;
    }
    if (rawBody === null && typeof Request !== "undefined" && input instanceof Request) {
      try {
        const cloned = input.clone();
        const txt = await cloned.text();
        return txt ? { text: txt, fromRequest: true, contentType } : null;
      } catch {
        return null;
      }
    }
    return null;
  }

  const sanitizedFileMarks = typeof WeakSet !== "undefined" ? new WeakSet() : null;
  const sanitizedSignatures = new Set();
  const sanitizedSizes = new Set();

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("message", (event) => {
      if (event.source !== window) return;
      const d = event.data;
      if (d && d.source === "CIPHERGATEWAY_ISOLATED" && d.type === "CG_MARK_SANITIZED") {
        const sz = Number(d.size || 0);
        sanitizedSignatures.add(`${d.name || ""}|${sz}`);
        if (sz > 0) sanitizedSizes.add(sz);
      }
    });
  }

  function detectImageMimeFromBytes(u8) {
    if (!u8 || u8.length < 12) return null;
    if (u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4e && u8[3] === 0x47) return "image/png";
    if (u8[0] === 0xff && u8[1] === 0xd8 && u8[2] === 0xff) return "image/jpeg";
    if (
      u8[0] === 0x52 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x46 &&
      u8[8] === 0x57 && u8[9] === 0x45 && u8[10] === 0x42 && u8[11] === 0x50
    ) {
      return "image/webp";
    }
    return null;
  }

  function bytesToBase64Main(u8) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < u8.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, u8.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function base64ToUint8ArrayMain(b64) {
    const bin = atob(b64 || "");
    const len = bin.length;
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  async function blobToBase64Main(blob) {
    if (typeof FileReader !== "undefined") {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const s = String(reader.result || "");
          const idx = s.indexOf(",");
          resolve(idx >= 0 ? s.slice(idx + 1) : s);
        };
        reader.onerror = () => reject(reader.error || new Error("FileReader failed"));
        reader.readAsDataURL(blob);
      });
    }
    const buf = await blob.arrayBuffer();
    return bytesToBase64Main(new Uint8Array(buf));
  }

  function requestBridgeFileSanitization(base64Data, filename, mimeType) {
    return new Promise((resolve, reject) => {
      const reqId = `cg_file_${Date.now()}_${++reqSeq}`;
      const timeoutMs = 28000;
      let settled = false;

      const finishReject = (reason) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        reject(new Error(reason));
      };
      const finishResolve = (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        resolve(val);
      };

      function onMessage(event) {
        if (event.source !== window) return;
        const d = event.data;
        if (!d || d.source !== "CIPHERGATEWAY_ISOLATED" || d.type !== "CG_FILE_SANITIZE_RES") return;
        if (d.reqId !== reqId) return;
        finishResolve(d);
      }

      const timer = setTimeout(() => {
        finishReject(`File sanitization timed out after ${timeoutMs}ms`);
      }, timeoutMs);

      try {
        window.addEventListener("message", onMessage);
        window.postMessage(
          {
            source: "CIPHERGATEWAY_MAIN",
            type: "CG_FILE_SANITIZE_REQ",
            reqId,
            base64Data,
            filename,
            mimeType
          },
          "*"
        );
      } catch (err) {
        finishReject(err && err.message ? err.message : "File IPC dispatch error");
      }
    });
  }

  function isTargetMediaDescriptor(name, mime) {
    const t = String(mime || "").toLowerCase();
    const n = String(name || "").toLowerCase();
    return t.startsWith("image/") || t === "application/pdf" || /\.(png|jpe?g|webp|pdf)$/i.test(n);
  }

  function markSanitizedItem(item, fallbackName) {
    if (!item) return;
    try {
      if (sanitizedFileMarks && typeof item === "object") sanitizedFileMarks.add(item);
      const sz = Number(item.size || 0);
      const sigName = String(item.name || fallbackName || "");
      sanitizedSignatures.add(`${sigName}|${sz}`);
      if (sz > 0) sanitizedSizes.add(sz);
    } catch (_e) {}
  }

  function isAlreadySanitizedItem(item, fallbackName) {
    if (!item) return false;
    if (sanitizedFileMarks && sanitizedFileMarks.has(item)) return true;
    const sz = Number(item.size || 0);
    if (sz > 0 && sanitizedSizes.has(sz)) return true;
    const sigName = String(item.name || fallbackName || "");
    if (sigName && sanitizedSignatures.has(`${sigName}|${sz}`)) return true;
    return false;
  }

  async function sanitizeFileOrBlobMain(fileOrBlob, fallbackName) {
    if (!fileOrBlob || isAlreadySanitizedItem(fileOrBlob, fallbackName)) {
      return { isMedia: false, changed: false, blocked: false, item: fileOrBlob };
    }
    let mime = String(fileOrBlob.type || "");
    const fname = String(fileOrBlob.name || fallbackName || "upload.png");
    if (!isTargetMediaDescriptor(fname, mime) && typeof fileOrBlob.slice === "function" && typeof Uint8Array !== "undefined") {
      try {
        const headBuf = await fileOrBlob.slice(0, 16).arrayBuffer();
        const detected = detectImageMimeFromBytes(new Uint8Array(headBuf));
        if (detected) mime = detected;
      } catch (_e) {}
    }
    if (!isTargetMediaDescriptor(fname, mime)) {
      return { isMedia: false, changed: false, blocked: false, item: fileOrBlob };
    }

    try {
      const b64 = await blobToBase64Main(fileOrBlob);
      const res = await requestBridgeFileSanitization(b64, fname, mime || "image/png");
      if (res && res.blocked) {
        return { isMedia: true, changed: false, blocked: true, reason: res.reason || "Blocked by CipherGateway", item: fileOrBlob };
      }
      if (res && res.ok && !res.bypass && res.base64Data) {
        const u8 = base64ToUint8ArrayMain(res.base64Data);
        const outMime = res.mimeType || mime || "image/png";
        const outName = res.filename || fname;
        const outItem =
          typeof File !== "undefined" && ((typeof File !== "undefined" && fileOrBlob instanceof File) || fallbackName)
            ? new File([u8], outName, { type: outMime })
            : new Blob([u8], { type: outMime });
        markSanitizedItem(outItem, outName);
        return { isMedia: true, changed: true, blocked: false, item: outItem };
      }
    } catch (_e) {}
    return { isMedia: true, changed: false, blocked: false, item: fileOrBlob };
  }

  async function sanitizeBinaryOrMultipartBody(body) {
    if (!body) return { handled: false };
    if (typeof FormData !== "undefined" && body instanceof FormData) {
      const entries = Array.from(body.entries());
      let hasMedia = false;
      let anyChanged = false;
      const rebuilt = new FormData();
      for (const [k, v] of entries) {
        if (typeof Blob !== "undefined" && v instanceof Blob) {
          const fname = typeof v.name === "string" ? v.name : `${k || "upload"}.bin`;
          const sres = await sanitizeFileOrBlobMain(v, fname);
          if (sres.blocked) return { handled: true, blocked: true, reason: sres.reason };
          if (sres.isMedia) hasMedia = true;
          if (sres.changed) anyChanged = true;
          rebuilt.append(k, sres.item, (sres.item && sres.item.name) || fname);
        } else {
          rebuilt.append(k, v);
        }
      }
      return hasMedia ? { handled: true, blocked: false, changed: anyChanged, body: rebuilt } : { handled: false };
    }
    if (typeof Blob !== "undefined" && body instanceof Blob) {
      const fname = typeof body.name === "string" ? body.name : "upload.bin";
      const sres = await sanitizeFileOrBlobMain(body, fname);
      if (sres.blocked) return { handled: true, blocked: true, reason: sres.reason };
      return sres.isMedia ? { handled: true, blocked: false, changed: sres.changed, body: sres.item } : { handled: false };
    }
    if (
      typeof Uint8Array !== "undefined" &&
      typeof Blob !== "undefined" &&
      (body instanceof ArrayBuffer || ArrayBuffer.isView(body))
    ) {
      const view = body instanceof ArrayBuffer
        ? new Uint8Array(body)
        : new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
      const magicMime = detectImageMimeFromBytes(view);
      if (magicMime) {
        const tmpBlob = new Blob([view], { type: magicMime });
        const sres = await sanitizeFileOrBlobMain(tmpBlob, "upload.png");
        if (sres.blocked) return { handled: true, blocked: true, reason: sres.reason };
        if (sres.changed && sres.item && typeof sres.item.arrayBuffer === "function") {
          const outArr = new Uint8Array(await sres.item.arrayBuffer());
          return { handled: true, blocked: false, changed: true, body: outArr };
        }
        return { handled: true, blocked: false, changed: false, body };
      }
    }
    return { handled: false };
  }

  if (ORIG_FETCH) {
    window.fetch = async function cipherGatewayFetch(input, init) {
      const urlStr = typeof input === "string"
        ? input
        : (input && typeof input.url === "string" ? input.url : String(input || ""));
      const method = (init && init.method) || (input && typeof input === "object" && input.method) || "GET";

      if (!shouldInterceptRequest(method, urlStr)) {
        return ORIG_FETCH(input, init);
      }

      const fetchHeadersSrc = (init && init.headers) || (input && typeof input === "object" && input.headers) || null;
      const googUploadCmd = extractHeader(fetchHeadersSrc, "x-goog-upload-command");
      if (googUploadCmd && init && init.body && isAlreadySanitizedItem(init.body, init.body.name)) {
        return ORIG_FETCH(input, init);
      }

      if (init && init.body !== undefined && init.body !== null) {
        const binRes = await sanitizeBinaryOrMultipartBody(init.body);
        if (binRes.handled) {
          if (binRes.blocked) {
            throw new Error(`HTTP 403 Blocked by CipherGateway: ${binRes.reason || "Media upload quarantined"}`);
          }
          const nextInit = Object.assign({}, init, { body: binRes.body });
          if (nextInit.headers) nextInit.headers = stripContentLengthHeader(nextInit.headers);
          return ORIG_FETCH(input, nextInit);
        }
      }

      if (shouldSkipTextInterceptionUrl(urlStr)) {
        return ORIG_FETCH(input, init);
      }

      const extracted = await extractFetchBodyText(input, init);
      if (!extracted || !extracted.text || !extracted.text.trim()) {
        return ORIG_FETCH(input, init);
      }

      let result;
      try {
        result = await requestBridgeSanitization(extracted.text, {
          transport: "fetch",
          method: String(method).toUpperCase(),
          url: urlStr,
          contentType: extracted.contentType
        });
      } catch (err) {
        // Strict Fail-Closed: abort fetch immediately without calling ORIG_FETCH
        throw err;
      }

      if (!result || typeof result.sanitizedPayload !== "string") {
        throw new Error("HTTP 403 Blocked by CipherGateway: Invalid sanitization result");
      }

      const cleanPayload = result.sanitizedPayload;
      if (extracted.fromRequest && typeof Request !== "undefined" && input instanceof Request) {
        const reqHeaders = stripContentLengthHeader(input.headers);
        const nextInit = {
          method: input.method,
          headers: reqHeaders,
          body: cleanPayload,
          credentials: input.credentials,
          mode: input.mode === "navigate" ? "same-origin" : input.mode,
          cache: input.cache,
          redirect: input.redirect,
          referrer: input.referrer
        };
        return ORIG_FETCH(new Request(input.url, nextInit));
      }

      const nextInit = Object.assign({}, init || {}, { body: cleanPayload });
      if (nextInit.headers) {
        nextInit.headers = stripContentLengthHeader(nextInit.headers);
      }
      return ORIG_FETCH(input, nextInit);
    };
  }

  if (XHRProto && ORIG_XHR_OPEN && ORIG_XHR_SEND) {
    XHRProto.open = function cipherGatewayXhrOpen(method, url, asyncFlag, user, password) {
      this._cgMethod = String(method || "GET").toUpperCase();
      this._cgUrl = String(url || "");
      this._cgAsync = asyncFlag === undefined ? true : Boolean(asyncFlag);
      this._cgHeaders = [];
      this._cgContentType = "";
      this._cgBlocked = false;
      this._cgIsGoogResumable = false;
      return ORIG_XHR_OPEN.apply(this, arguments);
    };

    if (ORIG_XHR_SET_HEADER) {
      XHRProto.setRequestHeader = function cipherGatewayXhrSetHeader(name, value) {
        const lower = String(name || "").toLowerCase();
        if (lower === "content-type") {
          this._cgContentType = String(value || "");
        }
        if (lower === "x-goog-upload-command") {
          this._cgIsGoogResumable = true;
        }
        if (lower !== "content-length") {
          return ORIG_XHR_SET_HEADER.apply(this, arguments);
        }
      };
    }

    function failClosedXhrAbort(xhr, reason) {
      xhr._cgBlocked = true;
      xhr._cgBlockReason = reason;
      try {
        const errEvt = typeof Event === "function" ? new Event("error") : { type: "error" };
        if (typeof xhr.dispatchEvent === "function") xhr.dispatchEvent(errEvt);
        if (typeof xhr.onerror === "function") xhr.onerror(errEvt);
        const endEvt = typeof Event === "function" ? new Event("loadend") : { type: "loadend" };
        if (typeof xhr.dispatchEvent === "function") xhr.dispatchEvent(endEvt);
        if (typeof xhr.onloadend === "function") xhr.onloadend(endEvt);
      } catch {}
    }

    XHRProto.send = function cipherGatewayXhrSend(body) {
      const xhr = this;
      const method = xhr._cgMethod || "GET";
      const urlStr = xhr._cgUrl || "";

      if (!shouldInterceptRequest(method, urlStr) || body === undefined || body === null) {
        return ORIG_XHR_SEND.call(xhr, body);
      }

      if (xhr._cgIsGoogResumable && body && isAlreadySanitizedItem(body, body.name)) {
        return ORIG_XHR_SEND.call(xhr, body);
      }

      const isPossibleBinaryUpload =
        (typeof Blob !== "undefined" && body instanceof Blob) ||
        (typeof FormData !== "undefined" && body instanceof FormData) ||
        (typeof Uint8Array !== "undefined" &&
          (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) &&
          detectImageMimeFromBytes(
            body instanceof ArrayBuffer
              ? new Uint8Array(body)
              : new Uint8Array(body.buffer, body.byteOffset, body.byteLength)
          ) !== null);

      if (isPossibleBinaryUpload) {
        if (xhr._cgAsync === false) {
          throw new Error("HTTP 403 Blocked by CipherGateway: Synchronous binary XHR blocked (Fail-Closed)");
        }
        sanitizeBinaryOrMultipartBody(body)
          .then((binRes) => {
            if (binRes.blocked) {
              failClosedXhrAbort(xhr, binRes.reason || "HTTP 403 Blocked by CipherGateway");
              return;
            }
            ORIG_XHR_SEND.call(xhr, binRes.handled ? binRes.body : body);
          })
          .catch((err) => {
            failClosedXhrAbort(xhr, err && err.message ? err.message : "HTTP 403 Blocked by CipherGateway");
          });
        return;
      }

      if (shouldSkipTextInterceptionUrl(urlStr)) {
        return ORIG_XHR_SEND.call(xhr, body);
      }

      let rawText = null;
      if (typeof body === "string") {
        rawText = body;
      } else if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
        rawText = body.toString();
      } else if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
        rawText = decodeBufferBody(body, xhr._cgContentType);
      }

      if (!rawText || !rawText.trim()) {
        return ORIG_XHR_SEND.call(xhr, body);
      }

      // Fail-Closed on synchronous XHR since Promises cannot block it safely
      if (xhr._cgAsync === false) {
        throw new Error("HTTP 403 Blocked by CipherGateway: Synchronous XHR blocked (Fail-Closed)");
      }

      requestBridgeSanitization(rawText, {
        transport: "xhr",
        method,
        url: urlStr,
        contentType: xhr._cgContentType || ""
      })
        .then((result) => {
          if (!result || typeof result.sanitizedPayload !== "string") {
            failClosedXhrAbort(xhr, "Invalid XHR sanitization payload");
            return;
          }
          ORIG_XHR_SEND.call(xhr, result.sanitizedPayload);
        })
        .catch((err) => {
          failClosedXhrAbort(xhr, err && err.message ? err.message : "HTTP 403 Blocked by CipherGateway");
        });
    };
  }

  // Attach detached dynamically-created <input type="file"> (used by Gemini/ChatGPT upload buttons)
  // so the ISOLATED-world capture-phase `change` listener can intercept selected files before upload.
  if (typeof HTMLInputElement !== "undefined" && HTMLInputElement.prototype && typeof HTMLInputElement.prototype.click === "function") {
    const ORIG_INPUT_CLICK = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function () {
      try {
        if (this && String(this.type || "").toLowerCase() === "file" && !this.isConnected) {
          const host = document.body || document.documentElement;
          if (host) {
            this.style.display = "none";
            this.setAttribute("data-cg-attached", "1");
            host.appendChild(this);
          }
        }
      } catch (_e) {}
      return ORIG_INPUT_CLICK.apply(this, arguments);
    };
  }
  // Intercept Shadow DOM & dynamically-wired <input type="file"> change listeners directly in MAIN world
  if (typeof EventTarget !== "undefined" && EventTarget.prototype && typeof EventTarget.prototype.addEventListener === "function") {
    const ORIG_ADD_LISTENER = EventTarget.prototype.addEventListener;
    const ORIG_REMOVE_LISTENER = EventTarget.prototype.removeEventListener;
    const cgListenerMap = typeof WeakMap !== "undefined" ? new WeakMap() : null;

    EventTarget.prototype.addEventListener = function (type, listener, options) {
      if (
        type === "change" &&
        this &&
        this.tagName === "INPUT" &&
        String(this.type || "").toLowerCase() === "file" &&
        (typeof listener === "function" || (listener && typeof listener.handleEvent === "function"))
      ) {
        const inputEl = this;
        const wrapped = function (evt) {
          const invokeOrig = (eObj) =>
            typeof listener === "function" ? listener.call(inputEl, eObj) : listener.handleEvent(eObj);

          if (inputEl._cgBypassChange || inputEl.getAttribute("data-cg-redacted") === "1") {
            return invokeOrig(evt);
          }

          const files = Array.from(inputEl.files || []);
          const hasUnsanitized = files.some(
            (f) => f && isTargetMediaDescriptor(f.name, f.type) && !isAlreadySanitizedItem(f, f.name)
          );
          if (!hasUnsanitized) {
            return invokeOrig(evt);
          }

          try {
            if (evt && typeof evt.stopImmediatePropagation === "function") evt.stopImmediatePropagation();
            if (evt && typeof evt.preventDefault === "function") evt.preventDefault();
          } catch (_e) {}

          (async () => {
            const safeDt = typeof DataTransfer !== "undefined" ? new DataTransfer() : null;
            let blocked = false;
            for (const f of files) {
              const sres = await sanitizeFileOrBlobMain(f, f.name);
              if (sres.blocked) {
                blocked = true;
                break;
              }
              if (safeDt && sres.item) safeDt.items.add(sres.item);
            }
            if (blocked) {
              try { inputEl.value = ""; } catch (_e) {}
              return;
            }
            if (safeDt) {
              try { inputEl.files = safeDt.files; } catch (_e) {}
            }
            inputEl._cgBypassChange = true;
            inputEl.setAttribute("data-cg-redacted", "1");
            try {
              invokeOrig(evt);
            } finally {
              setTimeout(() => {
                inputEl._cgBypassChange = false;
                try { inputEl.removeAttribute("data-cg-redacted"); } catch (_e) {}
              }, 350);
            }
          })();
        };

        if (cgListenerMap && typeof listener === "object") {
          cgListenerMap.set(listener, wrapped);
        } else if (cgListenerMap && typeof listener === "function") {
          cgListenerMap.set(listener, wrapped);
        }
        return ORIG_ADD_LISTENER.call(this, type, wrapped, options);
      }
      return ORIG_ADD_LISTENER.call(this, type, listener, options);
    };

    if (typeof ORIG_REMOVE_LISTENER === "function") {
      EventTarget.prototype.removeEventListener = function (type, listener, options) {
        const mapped = cgListenerMap && listener ? cgListenerMap.get(listener) : null;
        return ORIG_REMOVE_LISTENER.call(this, type, mapped || listener, options);
      };
    }
  }

  // Intercept File System Access API (window.showOpenFilePicker) when used by modern web apps
  if (typeof window !== "undefined" && typeof window.showOpenFilePicker === "function") {
    const ORIG_PICKER = window.showOpenFilePicker.bind(window);
    window.showOpenFilePicker = async function () {
      const handles = await ORIG_PICKER.apply(window, arguments);
      if (!Array.isArray(handles)) return handles;
      return handles.map((handle) => {
        if (!handle || typeof handle.getFile !== "function") return handle;
        const origGetFile = handle.getFile.bind(handle);
        handle.getFile = async function () {
          const rawFile = await origGetFile();
          const sres = await sanitizeFileOrBlobMain(rawFile, rawFile && rawFile.name);
          if (sres.blocked) {
            throw new DOMException(sres.reason || "Blocked by CipherGateway", "AbortError");
          }
          return sres.item || rawFile;
        };
        return handle;
      });
    };
  }
})();
