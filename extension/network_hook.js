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

  if (ORIG_FETCH) {
    window.fetch = async function cipherGatewayFetch(input, init) {
      const urlStr = typeof input === "string"
        ? input
        : (input && typeof input.url === "string" ? input.url : String(input || ""));
      const method = (init && init.method) || (input && typeof input === "object" && input.method) || "GET";

      if (!shouldInterceptRequest(method, urlStr)) {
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
      return ORIG_XHR_OPEN.apply(this, arguments);
    };

    if (ORIG_XHR_SET_HEADER) {
      XHRProto.setRequestHeader = function cipherGatewayXhrSetHeader(name, value) {
        const lower = String(name || "").toLowerCase();
        if (lower === "content-type") {
          this._cgContentType = String(value || "");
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
})();
