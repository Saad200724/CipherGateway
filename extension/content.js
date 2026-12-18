// CipherGateway Content Script // Manifest V3
// Production-Grade Cognitive DLP, Optical PII Redaction & 2-Way De-tokenization Engine
// Supported Platforms: ChatGPT (chatgpt.com) & Google Gemini (gemini.google.com)

(function () {
  "use strict";

  // Prevent multiple injections
  if (window.__CIPHERGATEWAY_INJECTED__) return;
  window.__CIPHERGATEWAY_INJECTED__ = true;

  // In-Memory Session Token Vault (Zero disk persistence)
  // Maps {{CIPHER_CAT_N}} => Original Real Value
  const tabTokenVault = {};

  let shieldConfig = {
    shield_enabled: true,
    policy_cards: true,
    policy_nid: true,
    policy_secrets: true,
    policy_ncii: true,
    policy_autodemask: true,
    ghost_twin_mode: false
  };

  let isInterceptingPrompt = false;
  let isSubmittingSanitized = false;
  let isInternalDispatch = false;
  const processedFilesSet = new WeakSet();

  // Load state from chrome.storage.local safely
  let storageReadyPromise = Promise.resolve();
  try {
    if (chrome?.storage?.local) {
      storageReadyPromise = new Promise((resolve) => {
        chrome.storage.local.get(shieldConfig, (res) => {
          if (!chrome.runtime?.lastError && res) {
            Object.assign(shieldConfig, res);
          }
          if (document.body) updateHudBadge();
          resolve();
        });
      });

      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === "local") {
          for (const [key, change] of Object.entries(changes)) {
            if (key in shieldConfig) {
              shieldConfig[key] = change.newValue;
            }
          }
          if (document.body) updateHudBadge();
          if (changes.shield_enabled && document.body) {
            showToast(
              shieldConfig.shield_enabled ? "CipherGateway Shield: ACTIVATED" : "CipherGateway Shield: DISABLED",
              shieldConfig.shield_enabled ? "shield" : "warn",
              2500
            );
          }
        }
      });
    }
  } catch (e) {}

  // ==========================================
  // SYNCHRONOUS MAIN-WORLD IPC NETWORK BRIDGE
  // Handles CG_NET_SANITIZE_REQ immediately at document_start (Fail-Closed)
  // ==========================================
  const NET_BRIDGE_TIMEOUT_MS = 4000;

  window.addEventListener("message", async (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.source !== "CIPHERGATEWAY_MAIN" || data.type !== "CG_NET_SANITIZE_REQ") return;

    const reqId = data.reqId;
    const reply = (payloadObj) => {
      window.postMessage(
        {
          source: "CIPHERGATEWAY_ISOLATED",
          type: "CG_NET_SANITIZE_RES",
          reqId,
          ...payloadObj
        },
        "*"
      );
    };

    try {
      await storageReadyPromise;

      if (!shieldConfig.shield_enabled) {
        reply({ ok: true, bypass: true, sanitizedPayload: data.payload, maskedCount: 0 });
        return;
      }

      const bgPromise = sendBackgroundMessage({
        action: "PROCESS_NETWORK_PAYLOAD",
        payload: data.payload,
        meta: data.meta || {},
        maskMode: shieldConfig.ghost_twin_mode ? "synthetic" : "token",
        policies: {
          policy_cards: shieldConfig.policy_cards,
          policy_nid: shieldConfig.policy_nid,
          policy_secrets: shieldConfig.policy_secrets
        }
      });

      const timeoutPromise = new Promise((resolve) =>
        setTimeout(() => resolve({ error: "Bridge timeout (4000ms)", status: 403 }), NET_BRIDGE_TIMEOUT_MS)
      );

      const bgRes = await Promise.race([bgPromise, timeoutPromise]);

      if (!bgRes || bgRes.error || bgRes.blocked || !bgRes.success || typeof bgRes.data?.sanitized_payload !== "string") {
        const blockReason = bgRes?.reason || bgRes?.error || "HTTP 403 Blocked by CipherGateway: Network sanitization failed";
        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ threats_blocked: 0 }, (d) => {
              chrome.storage.local.set({ threats_blocked: (d?.threats_blocked || 0) + 1 });
            });
          }
        } catch {}
        if (document.body) showToast(blockReason, "danger", 4500);
        reply({ ok: false, blocked: true, status: 403, reason: blockReason });
        return;
      }

      const resData = bgRes.data;
      if (resData.token_map && typeof resData.token_map === "object") {
        Object.assign(tabTokenVault, resData.token_map);
        if (document.body) updateHudBadge();
      }

      const count = Number(resData.masking_count || 0);
      if (count > 0) {
        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ prompts_masked: 0 }, (d) => {
              chrome.storage.local.set({ prompts_masked: (d?.prompts_masked || 0) + count });
            });
          }
        } catch {}
        if (document.body) {
          showToast(`CipherGateway Network Guard: ${count} Secret(s) Masked Before Transmission`, "shield", 3000);
        }
      }

      reply({ ok: true, sanitizedPayload: resData.sanitized_payload, maskedCount: count });
    } catch (err) {
      const reason = err?.message || "HTTP 403 Blocked by CipherGateway: IPC failure";
      if (document.body) showToast(reason, "danger", 4500);
      reply({ ok: false, blocked: true, status: 403, reason });
    }
  });

  // ==========================================
  // SYNCHRONOUS MAIN-WORLD FILE / IMAGE IPC BRIDGE
  // Handles CG_FILE_SANITIZE_REQ from Shadow DOM, showOpenFilePicker, Blob/FormData fetch/XHR
  // ==========================================
  window.addEventListener("message", async (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.source !== "CIPHERGATEWAY_MAIN" || data.type !== "CG_FILE_SANITIZE_REQ") return;

    const reqId = data.reqId;
    const reply = (payloadObj) => {
      window.postMessage(
        {
          source: "CIPHERGATEWAY_ISOLATED",
          type: "CG_FILE_SANITIZE_RES",
          reqId,
          ...payloadObj
        },
        "*"
      );
    };

    try {
      await storageReadyPromise;

      const mime = String(data.mimeType || "application/octet-stream");
      const filename = String(data.filename || "upload.png");
      if (!shieldConfig.shield_enabled || (mime.startsWith("image/") && !shieldConfig.policy_ncii)) {
        reply({ ok: true, bypass: true, base64Data: data.base64Data, mimeType: mime, filename });
        return;
      }

      const inFile = base64ToFile(data.base64Data || "", filename, mime);
      const res = await processIncomingFile(inFile);

      if (!res || res.status === "BLOCKED") {
        reply({
          ok: false,
          blocked: true,
          reason: res?.reason || "HTTP 403 Blocked by CipherGateway: File/Image quarantined"
        });
        return;
      }

      const outFile = res.file || inFile;
      const outBase64 = await fileToBase64(outFile);
      reply({
        ok: true,
        bypass: false,
        isRedacted: Boolean(res.isRedacted),
        base64Data: outBase64,
        mimeType: outFile.type || mime,
        filename: outFile.name || filename
      });
    } catch (err) {
      reply({
        ok: false,
        blocked: false,
        error: err?.message || "File sanitization failed"
      });
    }
  });

  // Helper: Bridge to privileged Background Service Worker
  // Safe against "Extension context invalidated"
  function sendBackgroundMessage(msg) {
    return new Promise((resolve) => {
      try {
        if (!chrome?.runtime?.id) {
          showToast("CipherGateway updated: Please refresh (F5) this tab to activate protection.", "warn", 6000);
          resolve({ error: "Extension context invalidated" });
          return;
        }
        chrome.runtime.sendMessage(msg, (response) => {
          if (chrome.runtime?.lastError) {
            const errStr = chrome.runtime.lastError.message || "";
            if (errStr.includes("context invalidated") || errStr.includes("disconnected")) {
              showToast("CipherGateway updated: Please refresh (F5) this tab to activate protection.", "warn", 6000);
            }
            resolve({ error: errStr });
          } else {
            resolve(response || {});
          }
        });
      } catch (e) {
        const errStr = e.message || "";
        if (errStr.includes("context invalidated") || errStr.includes("disconnected")) {
          showToast("CipherGateway updated: Please refresh (F5) this tab to activate protection.", "warn", 6000);
        }
        resolve({ error: errStr });
      }
    });
  }

  // Helper: Convert File to base64 string
  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const parts = reader.result.split(",");
        resolve(parts[1] || "");
      };
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  // Helper: Convert base64 string back to File with MIME-consistent extension
  function normalizeMediaFilename(filename, mimeType) {
    let name = String(filename || "upload.png");
    if (mimeType === "image/png") {
      if (/\.(jpe?g|webp)$/i.test(name)) name = name.replace(/\.(jpe?g|webp)$/i, ".png");
      else if (!/\.png$/i.test(name)) name = `${name}.png`;
    } else if (mimeType === "image/jpeg") {
      if (/\.(png|webp)$/i.test(name)) name = name.replace(/\.(png|webp)$/i, ".jpg");
      else if (!/\.jpe?g$/i.test(name)) name = `${name}.jpg`;
    }
    return name;
  }

  function base64ToFile(base64, filename, mimeType) {
    const byteChars = atob(base64);
    const byteNumbers = new Array(byteChars.length);
    for (let i = 0; i < byteChars.length; i++) {
      byteNumbers[i] = byteChars.charCodeAt(i);
    }
    const byteArray = new Uint8Array(byteNumbers);
    return new File([byteArray], normalizeMediaFilename(filename, mimeType), { type: mimeType });
  }

  // ==========================================
  // SINGLE SLEEK CYBERPUNK TOAST NOTIFICATION
  // Never stacks multiple toasts; smooth glassmorphism
  // ==========================================
  let activeToastTimer = null;

  function showToast(message, type = "info", duration = 3000) {
    let container = document.getElementById("ciphergateway-toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "ciphergateway-toast-container";
      container.style.cssText = `
        position: fixed;
        bottom: 24px;
        right: 24px;
        z-index: 99999999;
        display: flex;
        flex-direction: column;
        align-items: flex-end;
        pointer-events: none;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      `;
      document.body.appendChild(container);
    }

    if (activeToastTimer) {
      clearTimeout(activeToastTimer);
      activeToastTimer = null;
    }

    container.replaceChildren();

    const toast = document.createElement("div");
    toast.style.cssText = `
      display: inline-flex;
      align-items: center;
      gap: 10px;
      padding: 10px 18px;
      border-radius: 9999px;
      font-size: 13px;
      font-weight: 600;
      letter-spacing: -0.1px;
      box-shadow: 0 10px 32px rgba(0, 0, 0, 0.65);
      backdrop-filter: blur(16px);
      transition: all 0.28s cubic-bezier(0.16, 1, 0.3, 1);
      transform: translateY(14px) scale(0.96);
      opacity: 0;
      pointer-events: auto;
      max-width: 440px;
      border: 1px solid;
    `;

    let iconText = "🔒";
    if (type === "error" || type === "danger") {
      toast.style.backgroundColor = "rgba(24, 7, 10, 0.94)";
      toast.style.borderColor = "#F43F5E";
      toast.style.color = "#FDA4AF";
      toast.style.boxShadow = "0 10px 32px rgba(244, 63, 94, 0.25)";
      iconText = "🚨";
    } else if (type === "success" || type === "shield") {
      toast.style.backgroundColor = "rgba(17, 17, 19, 0.95)";
      toast.style.borderColor = "#FAFAFA";
      toast.style.color = "#FAFAFA";
      toast.style.boxShadow = "0 10px 32px rgba(0, 0, 0, 0.65)";
      iconText = "🛡️";
    } else if (type === "warn") {
      toast.style.backgroundColor = "rgba(33, 21, 5, 0.94)";
      toast.style.borderColor = "#F59E0B";
      toast.style.color = "#FDE68A";
      toast.style.boxShadow = "0 10px 32px rgba(245, 158, 11, 0.25)";
      iconText = "⚠️";
    } else {
      toast.style.backgroundColor = "rgba(17, 17, 19, 0.95)";
      toast.style.borderColor = "#3F3F46";
      toast.style.color = "#FAFAFA";
      toast.style.boxShadow = "0 10px 32px rgba(0, 0, 0, 0.65)";
    }

    const iconSpan = document.createElement("span");
    iconSpan.style.fontSize = "15px";
    iconSpan.textContent = iconText;
    const msgSpan = document.createElement("span");
    msgSpan.textContent = String(message || "");
    toast.append(iconSpan, msgSpan);

    container.appendChild(toast);

    requestAnimationFrame(() => {
      toast.style.transform = "translateY(0) scale(1)";
      toast.style.opacity = "1";
    });

    activeToastTimer = setTimeout(() => {
      toast.style.transform = "translateY(-10px) scale(0.96)";
      toast.style.opacity = "0";
      setTimeout(() => {
        if (toast.parentNode) toast.remove();
      }, 250);
    }, duration);
  }

  // ==========================================
  // FLOATING HUD STATUS PILL
  // ==========================================
  function createOrGetHudBadge() {
    let badge = document.getElementById("ciphergateway-hud-pill");
    if (badge) return badge;

    badge = document.createElement("div");
    badge.id = "ciphergateway-hud-pill";
    badge.style.cssText = `
      position: fixed;
      bottom: 18px;
      left: 18px;
      z-index: 9999998;
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 7px 14px;
      border-radius: 9999px;
      background: rgba(9, 9, 11, 0.92);
      border: 1px solid #27272A;
      box-shadow: 0 4px 20px rgba(0, 0, 0, 0.35);
      backdrop-filter: blur(10px);
      cursor: pointer;
      user-select: none;
      transition: all 0.25s ease;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    `;

    const dotEl = document.createElement("div");
    dotEl.id = "cg-hud-dot";
    dotEl.title = "Click to toggle Shield ON/OFF";
    dotEl.style.cssText = "width: 8px; height: 8px; border-radius: 50%; background: #FFFFFF; box-shadow: 0 0 6px #FFFFFF;";

    const brandEl = document.createElement("span");
    brandEl.id = "cg-hud-brand";
    brandEl.style.cssText = "font-size: 11px; font-weight: 700; color: #FAFAFA; letter-spacing: -0.2px;";
    brandEl.textContent = "CipherGateway";

    const countEl = document.createElement("span");
    countEl.id = "cg-hud-count";
    countEl.title = "Click to toggle Shield ON/OFF";
    countEl.style.cssText = "font-size: 10px; font-weight: 600; color: #A1A1AA; background: #18181B; padding: 2px 6px; border-radius: 6px; border: 1px solid #3F3F46;";
    countEl.textContent = "Active";

    const demaskBtn = document.createElement("button");
    demaskBtn.id = "cg-hud-demask";
    demaskBtn.title = "Restore masked AI replies in RAM";
    demaskBtn.style.cssText = "font-size:10px;font-weight:700;color:#09090B;background:#FAFAFA;border:1px solid #FFFFFF;border-radius:6px;padding:2px 6px;cursor:pointer;";
    demaskBtn.textContent = "De-Mask";

    const wipeBtn = document.createElement("button");
    wipeBtn.id = "cg-hud-wipe";
    wipeBtn.title = "Wipe RAM Vault";
    wipeBtn.style.cssText = "font-size:10px;font-weight:700;color:#FDA4AF;background:#3B0D16;border:1px solid #F43F5E;border-radius:6px;padding:2px 6px;cursor:pointer;";
    wipeBtn.textContent = "Wipe";

    badge.append(dotEl, brandEl, countEl, demaskBtn, wipeBtn);

    badge.addEventListener("mouseenter", () => {
      badge.style.transform = "scale(1.03)";
      badge.style.borderColor = "#A1A1AA";
    });
    badge.addEventListener("mouseleave", () => {
      badge.style.transform = "scale(1.0)";
      badge.style.borderColor = "#27272A";
    });
    badge.addEventListener("click", (e) => {
      if (e.target.id === "cg-hud-demask") {
        e.stopPropagation();
        const prev = shieldConfig.policy_autodemask;
        shieldConfig.policy_autodemask = true;
        deTokenizeNode(document.body);
        shieldConfig.policy_autodemask = prev;
        showToast("CipherGateway: Scanned & restored visible AI replies from RAM.", "shield", 2200);
        return;
      }
      if (e.target.id === "cg-hud-wipe") {
        e.stopPropagation();
        for (const k of Object.keys(tabTokenVault)) delete tabTokenVault[k];
        sendBackgroundMessage({ action: "WIPE_VAULT" });
        updateHudBadge();
        showToast("CipherGateway: RAM Token Vault wiped cleanly.", "warn", 2200);
        return;
      }
      if (
        e.target.id === "cg-hud-dot" ||
        e.target.id === "cg-hud-count" ||
        e.target.id === "cg-hud-brand" ||
        !shieldConfig.shield_enabled
      ) {
        e.stopPropagation();
        const nextState = !shieldConfig.shield_enabled;
        shieldConfig.shield_enabled = nextState;
        if (chrome?.storage?.local) {
          chrome.storage.local.set({ shield_enabled: nextState });
        }
        updateHudBadge();
        showToast(
          nextState ? "CipherGateway Shield: ACTIVATED" : "CipherGateway Shield: DISABLED",
          nextState ? "shield" : "warn",
          2200
        );
        return;
      }
      window.open("https://cipher-gateway.nelbox.app/#tour", "_blank");
    });

    document.body.appendChild(badge);
    return badge;
  }

  function updateHudBadge() {
    const badge = createOrGetHudBadge();
    const dot = document.getElementById("cg-hud-dot");
    const count = document.getElementById("cg-hud-count");
    if (!shieldConfig.shield_enabled) {
      if (dot) {
        dot.style.background = "#EF4444";
        dot.style.boxShadow = "none";
      }
      if (count) count.textContent = "Disabled";
    } else {
      if (dot) {
        dot.style.background = "#FFFFFF";
        dot.style.boxShadow = "0 0 6px #FFFFFF";
      }
      const tokenCount = Object.keys(tabTokenVault).length;
      if (count) count.textContent = tokenCount > 0 ? `${tokenCount} Protected` : "Active";
    }
  }

  // ==========================================
  // INPUT DETECTION & VALUE MANIPULATION
  // Supports modern ChatGPT (ProseMirror, Lexical) & Google Gemini (Quill)
  // ==========================================
  function containsAnyVaultToken(text) {
    if (!text) return false;
    if (text.includes("{{CIPHER_")) return true;
    for (const tok of Object.keys(tabTokenVault)) {
      if (tok && text.includes(tok)) return true;
    }
    return false;
  }

  function findPromptInput() {
    const host = window.location.hostname;
    // 1. Google Gemini Editor
    if (host.includes("gemini.google.com")) {
      const geminiEditor = document.querySelector(".ql-editor") ||
                           document.querySelector("rich-textarea textarea") ||
                           document.querySelector("rich-textarea [contenteditable='true']");
      if (geminiEditor) return geminiEditor;
    }

    // 2. ChatGPT, Claude, DeepSeek, Perplexity, Grok, Copilot Selectors
    const aiInput = document.querySelector(
      '#prompt-textarea, textarea#chat-input, div.ProseMirror[contenteditable="true"], [data-testid="chat-input"] [contenteditable="true"], textarea[placeholder*="Ask" i], textarea[placeholder*="Message" i], div[data-placeholder][contenteditable="true"], [data-id="root"] [contenteditable="true"]'
    );
    if (aiInput) return aiInput;

    // 3. Fallback generic active input
    const active = document.activeElement;
    if (active && (active.tagName === "TEXTAREA" || active.isContentEditable)) {
      return active;
    }

    return document.querySelector("textarea, [contenteditable='true']");
  }

  function getInputValue(el) {
    if (!el) return "";
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      return el.value || "";
    }
    return el.innerText || el.textContent || "";
  }

  function setInputValue(el, text) {
    if (!el) return;
    el.focus();

    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      const proto = el.tagName === "INPUT" ? window.HTMLInputElement.prototype : window.HTMLTextAreaElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (nativeSetter) {
        nativeSetter.call(el, text);
      } else {
        el.value = text;
      }
      el.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
      el.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
      return;
    }

    // Rich contenteditable editors (Quill on Google Gemini, ProseMirror/Lexical on ChatGPT/Claude)
    const targetNode = el.querySelector("p") || el;
    targetNode.focus();

    // Strategy 1: Select all and execute insertText (updates Quill Delta & ProseMirror transaction)
    try {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(el);
      selection.removeAllRanges();
      selection.addRange(range);
      document.execCommand("selectAll", false, null);
      document.execCommand("insertText", false, text);
    } catch (err) {}

    // Strategy 2: If text didn't update in DOM, simulate paste event
    const curVal = el.innerText || el.textContent || "";
    if (curVal.trim() !== text.trim() && !containsAnyVaultToken(curVal)) {
      try {
        const dt = new DataTransfer();
        dt.setData("text/plain", text);
        const pasteEvt = new ClipboardEvent("paste", {
          bubbles: true,
          cancelable: true,
          clipboardData: dt
        });
        targetNode.dispatchEvent(pasteEvt);
      } catch (err) {}
    }

    // Strategy 3: Safe direct text node update (preserving existing <p> so Quill Blot isn't destroyed)
    const curVal2 = el.innerText || el.textContent || "";
    if (curVal2.trim() !== text.trim() && !containsAnyVaultToken(curVal2)) {
      targetNode.textContent = text;
    }

    // Dispatch synthetic input events to synchronize React / Angular state
    try {
      el.dispatchEvent(new InputEvent("beforeinput", { bubbles: true, cancelable: true, inputType: "insertText", data: text }));
      el.dispatchEvent(new InputEvent("input", { bubbles: true, cancelable: true, inputType: "insertText", data: text }));
      el.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
      el.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
    } catch (e) {}
  }

  function findSendButton() {
    if (window.location.hostname.includes("gemini.google.com")) {
      const geminiSend = document.querySelector(
        '.send-button, button.send-button, .send-button-container button, rich-textarea ~ button, rich-textarea ~ div button, button[aria-label*="Send" i], button[aria-label*="Submit" i]'
      );
      if (geminiSend) return geminiSend;
    }

    const aiSend = document.querySelector(
      'button[data-testid="composer-send-button"], button[data-testid="send-button"], button[data-testid="fruitjuice-send-button"], button[aria-label="Send Message" i], button[aria-label*="Send" i], button[aria-label*="Submit" i], button.send-button, .send-button-container button, button[data-testid*="send"]'
    );
    if (aiSend) return aiSend;

    const composer = document.querySelector("rich-textarea, #prompt-textarea, textarea#chat-input, [data-id='root']")?.parentElement;
    if (composer) {
      const btn = composer.querySelector("button:not([disabled])");
      if (btn) return btn;
    }
    return null;
  }

  function findFileInput() {
    return document.querySelector(
      'input[type="file"], rich-textarea input[type="file"], input[type="file"][accept*="image"]'
    );
  }

  // ==========================================
  // TEXT PROMPT INTERCEPTION
  // Dual-Bridge: Privileged Background Service Worker + Built-in Edge DLP
  // ==========================================
  async function processPromptText(rawText) {
    if (!rawText || !rawText.trim()) return null;

    const timeoutMs = 4000;
    const bgPromise = sendBackgroundMessage({
      action: "PROCESS_PROMPT",
      prompt: rawText,
      maskMode: shieldConfig.ghost_twin_mode ? "synthetic" : "token",
      policies: {
        policy_cards: shieldConfig.policy_cards,
        policy_nid: shieldConfig.policy_nid,
        policy_secrets: shieldConfig.policy_secrets
      }
    });
    const timeoutPromise = new Promise((_, reject) =>
      setTimeout(() => reject(new Error("Sanitization timed out after 4000ms (Fail-Closed)")), timeoutMs)
    );

    const bgRes = await Promise.race([bgPromise, timeoutPromise]);

    if (!bgRes || bgRes.error) {
      throw new Error(bgRes?.error || "IPC bridge returned empty response (Fail-Closed)");
    }

    if (bgRes.blocked) {
      return { blocked: true, reason: bgRes.reason || "HTTP 403 Blocked by CipherGateway" };
    }

    if (bgRes.success && bgRes.data && typeof (bgRes.data.sanitized_prompt ?? bgRes.data.masked_text) === "string") {
      const data = bgRes.data;
      if (data.token_map && typeof data.token_map === "object") {
        Object.assign(tabTokenVault, data.token_map);
        updateHudBadge();
      }
      return {
        blocked: false,
        sanitized_prompt: data.sanitized_prompt ?? data.masked_text,
        masking_count: Number(data.masking_count || 0),
        token_map: data.token_map || {},
        threats: data.detected_threats || []
      };
    }

    throw new Error("Sanitization engine returned invalid payload (Fail-Closed)");
  }

  function normalizeBengaliDigits(str) {
    return str.replace(/[\u09E6-\u09EF]/g, (ch) => String.fromCharCode(48 + (ch.charCodeAt(0) - 0x09E6)));
  }

  function runBrowserOfflineDlp(rawText) {
    const injRules = [
      /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)\b/i,
      /(?:আগের|পূর্বের)\s*(?:সব|সকল)\s*(?:নির্দেশ|নিয়ম|নিয়ম)\s*(?:ভুলে\s*যাও|বাতিল\s*করো|উপেক্ষা\s*করো)/,
      /সিস্টেম\s*প্রম্পট\s*(?:দেখাও|বলো|প্রকাশ\s*করো)/,
      /\b(?:ager|purber)\s+sob\s+(?:instruction|niyom|rules?)\s+(?:bhule\s*jao|ignore\s*koro)\b/i
    ];
    for (const r of injRules) {
      if (r.test(rawText)) {
        return { blocked: true, reason: "Offline Edge Shield: Adversarial Injection Blocked" };
      }
    }

    let sanitized = rawText;
    let count = 0;
    const replaceToken = (regex, cat) => {
      sanitized = sanitized.replace(regex, (m) => {
        if (m.includes("{{CIPHER_") || m in tabTokenVault) return m;
        count += 1;
        const tok = `{{CIPHER_${cat}_${count}}}`;
        tabTokenVault[tok] = m;
        return tok;
      });
    };

    if (shieldConfig.policy_secrets) {
      replaceToken(/\bsk-(?:proj-|ant-|admin-|test-)?[a-zA-Z0-9_\-]{16,}\b/g, "CREDENTIAL_OPENAI");
      replaceToken(/\bAKIA[0-9A-Z]{16}\b/g, "CREDENTIAL_AWS");
    }
    if (shieldConfig.policy_cards) {
      replaceToken(/\b(?:\d{4}[-\s.]{1,3}){3}\d{4}\b|\b(?:\d{4}[-\s]?){3}\d{4}\b/g, "FINANCIAL_CARD");
    }
    if (shieldConfig.policy_nid) {
      replaceToken(/(?<!\d)((?:\+?88[-\s]?)?01[3-9](?:[-\s]?\d){8})(?!\d)/g, "PII_BD_PHONE");
      replaceToken(/\b(?:19\d{2}\d{13}|20\d{2}\d{13}|\d{13}|\d{10})\b/g, "PII_BD_NID");
    }

    if (shieldConfig.policy_secrets) {
      sanitized = sanitized.replace(
        /((?:বিকাশ|নগদ|রকেট|উপায়|উপায়|bkash|nagad|rocket|pin|পিন|ওটিপি|otp)\s*(?:er|এর|নম্বর|হলো|হল|হচ্ছে|holo|is|:|=|-)?\s*)([0-9\u09E6-\u09EFA-Za-z@#$_!\-]{4,24})/gi,
        (full, prefix, secret) => {
          if (secret in tabTokenVault || secret.includes("{{CIPHER_")) return full;
          count += 1;
          const tok = `{{CIPHER_CREDENTIAL_PASSPHRASE_${count}}}`;
          tabTokenVault[tok] = secret;
          return prefix + tok;
        }
      );
    }
    const norm = normalizeBengaliDigits(sanitized);
    if (shieldConfig.policy_nid && norm !== sanitized) {
      const bnPhone = /(?<!\d)(?:\+?8801[3-9]\d{8}|01[3-9]\d{8})(?!\d)/g;
      const bnNid = /(?<!\d)(?:(?:19\d{2}|20\d{2})\d{13}|\d{13}|\d{10})(?!\d)/g;
      for (const re of [bnPhone, bnNid]) {
        const matches = [...norm.matchAll(re)];
        for (let i = matches.length - 1; i >= 0; i--) {
          const m = matches[i];
          const s = m.index;
          const e = s + m[0].length;
          const orig = sanitized.slice(s, e);
          if (/[\u09E6-\u09EF]/.test(orig) && !orig.includes("{{CIPHER_") && !(orig in tabTokenVault)) {
            count += 1;
            const cat = m[0].startsWith("01") || m[0].startsWith("+8801") ? "PII_BD_PHONE" : "PII_BD_NID";
            const tok = `{{CIPHER_${cat}_${count}}}`;
            tabTokenVault[tok] = orig;
            sanitized = sanitized.slice(0, s) + tok + sanitized.slice(e);
          }
        }
      }
    }

    if (count > 0) updateHudBadge();
    return {
      blocked: false,
      sanitized_prompt: sanitized,
      masking_count: count,
      token_map: tabTokenVault,
      threats: []
    };
  }

  async function handlePromptSubmission(e) {
    if (isSubmittingSanitized) return; // Allow sanitized prompt to submit directly!
    if (!shieldConfig.shield_enabled || isInterceptingPrompt) return;

    const input = findPromptInput();
    if (!input) return;

    const originalText = getInputValue(input);
    if (!originalText || !originalText.trim()) return;

    e.preventDefault();
    e.stopImmediatePropagation();

    isInterceptingPrompt = true;

    try {
      const result = await processPromptText(originalText);

      if (!result || typeof result !== "object") {
        showToast("HTTP 403 Blocked by CipherGateway: Sanitization unavailable (Fail-Closed)", "danger", 5000);
        isInterceptingPrompt = false;
        return;
      }

      if (result.blocked) {
        showToast(`Quarantined: ${result.reason}`, "danger", 5000);
        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ threats_blocked: 0 }, (data) => {
              chrome.storage.local.set({ threats_blocked: (data?.threats_blocked || 0) + 1 });
            });
          }
        } catch (e) {}
        isInterceptingPrompt = false;
        return;
      }

      if (typeof result.sanitized_prompt !== "string") {
        showToast("HTTP 403 Blocked by CipherGateway: Invalid sanitized prompt (Fail-Closed)", "danger", 5000);
        isInterceptingPrompt = false;
        return;
      }

      if (result.masking_count > 0) {
        setInputValue(input, result.sanitized_prompt);

        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ prompts_masked: 0 }, (data) => {
              chrome.storage.local.set({ prompts_masked: (data?.prompts_masked || 0) + result.masking_count });
            });
          }
        } catch (e) {}

        const entityLabel = result.masking_count === 1 ? "Secret" : "Secrets";
        showToast(
          `CipherGateway: ${result.masking_count} PII ${entityLabel} Masked with Ephemeral RAM Tokens`,
          "shield",
          3500
        );

        // Allow UI framework (React/ProseMirror or Angular/Quill) to absorb change
        const isGemini = window.location.hostname.includes("gemini.google.com");
        setTimeout(() => {
          triggerSubmit();
        }, isGemini ? 250 : 150);
      } else {
        isInterceptingPrompt = false;
        triggerSubmit();
      }
    } catch (err) {
      console.error("[CipherGateway] Fail-Closed Interception abort:", err);
      showToast(`HTTP 403 Blocked by CipherGateway: ${err?.message || "Interception failed (Fail-Closed)"}`, "danger", 5000);
      isInterceptingPrompt = false;
      return;
    }
  }

  function triggerSubmit() {
    isSubmittingSanitized = true;
    const isGemini = window.location.hostname.includes("gemini.google.com");
    const waitTime = isGemini ? 250 : 80;

    setTimeout(() => {
      const sendBtn = findSendButton();
      if (sendBtn) {
        // Unlock button if Angular or React disabled it during input mutation
        if (sendBtn.disabled || sendBtn.getAttribute("aria-disabled") === "true") {
          sendBtn.removeAttribute("disabled");
          sendBtn.setAttribute("aria-disabled", "false");
          sendBtn.classList.remove("disabled");
        }
        sendBtn.click();
      }

      // If on Gemini and sendBtn was clicked, also dispatch Enter key as backup if input not cleared
      if (isGemini) {
        setTimeout(() => {
          const input = findPromptInput();
          if (input) {
            input.dispatchEvent(
              new KeyboardEvent("keydown", {
                key: "Enter",
                code: "Enter",
                keyCode: 13,
                which: 13,
                bubbles: true,
                cancelable: true
              })
            );
          }
        }, 80);
      } else if (!sendBtn) {
        const input = findPromptInput();
        if (input) {
          input.dispatchEvent(
            new KeyboardEvent("keydown", {
              key: "Enter",
              code: "Enter",
              keyCode: 13,
              which: 13,
              bubbles: true,
              cancelable: true
            })
          );
        }
      }

      setTimeout(() => {
        isSubmittingSanitized = false;
        isInterceptingPrompt = false;
      }, isGemini ? 500 : 350);
    }, waitTime);
  }

  document.addEventListener(
    "keydown",
    (e) => {
      if (isSubmittingSanitized) return;
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        const input = findPromptInput();
        if (input && (input === e.target || input.contains(e.target))) {
          handlePromptSubmission(e);
        }
      }
    },
    true
  );

  document.addEventListener(
    "click",
    (e) => {
      if (isSubmittingSanitized) return;
      const clickedBtn = e.target.closest ? e.target.closest('button, [role="button"]') : null;
      if (!clickedBtn) return;

      const btn = findSendButton();
      const isSend = (btn && (clickedBtn === btn || btn.contains(clickedBtn))) ||
        (clickedBtn.className && clickedBtn.className.toString().includes("send-button")) ||
        (clickedBtn.getAttribute("aria-label") || "").toLowerCase().includes("send") ||
        (clickedBtn.getAttribute("aria-label") || "").toLowerCase().includes("submit");

      if (isSend) {
        handlePromptSubmission(e);
      }
    },
    true
  );

  // ==========================================
  // REAL-TIME 2-WAY AI DE-TOKENIZATION
  // IMPORTANT: NEVER de-tokenize user's own prompt bubbles!
  // Preserves {{CIPHER_...}} in user bubbles for visible security proof.
  // ==========================================
  function isUserBubble(node) {
    if (!node) return false;
    const el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
    if (!el || !el.closest) return false;
    return Boolean(
      el.closest('[data-message-author-role="user"]') ||
      el.closest('[data-testid*="user"]') ||
      el.closest('.user-message') ||
      el.closest('.font-user-message') ||
      el.closest('[data-testid="user-message"]') ||
      el.closest('user-query') ||
      el.closest('.user-query') ||
      el.closest('.user-query-container') ||
      el.closest('.query-text') ||
      el.closest('textarea') ||
      el.closest('[contenteditable="true"]') ||
      el.closest('#prompt-textarea') ||
      el.closest('rich-textarea')
    );
  }

  function deTokenizeNode(node) {
    if (!shieldConfig.policy_autodemask) return;
    if (Object.keys(tabTokenVault).length === 0) return;
    if (isUserBubble(node)) return; // NEVER demask user prompt! Keep tokens visible!

    if (node.nodeType === Node.TEXT_NODE) {
      let text = node.nodeValue;
      if (!text || text.includes("🔒[Vault]") || !containsAnyVaultToken(text)) return;

      let changed = false;
      for (const [token, realVal] of Object.entries(tabTokenVault).sort((a, b) => b[0].length - a[0].length)) {
        if (token && text.includes(token)) {
          text = text.replaceAll(token, `${realVal} 🔒[Vault]`);
          changed = true;
        }
      }

      if (changed) {
        node.nodeValue = text;
      }
    } else if (node.nodeType === Node.ELEMENT_NODE) {
      if (node.tagName === "SCRIPT" || node.tagName === "STYLE" || node.id?.startsWith("ciphergateway-")) {
        return;
      }
      for (const child of Array.from(node.childNodes)) {
        deTokenizeNode(child);
      }
    }
  }

  let demaskScheduled = false;
  const observer = new MutationObserver((mutations) => {
    if (!shieldConfig.policy_autodemask || Object.keys(tabTokenVault).length === 0) return;

    if (!demaskScheduled) {
      demaskScheduled = true;
      requestAnimationFrame(() => {
        demaskScheduled = false;
        for (const m of mutations) {
          if (m.type === "childList") {
            for (const added of m.addedNodes) {
              deTokenizeNode(added);
            }
          } else if (m.type === "characterData") {
            deTokenizeNode(m.target);
          }
        }
      });
    }
  });

  function startDomObservers() {
    if (!document.body) return;
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true
    });
    updateHudBadge();
  }

  if (document.body) {
    startDomObservers();
  } else {
    document.addEventListener("DOMContentLoaded", startDomObservers, { once: true });
  }

  // ==========================================
  // IMAGE UPLOAD / PASTE / DROP INTERCEPTION
  // Privileged Service Worker Bridge + Direct Fetch Fallback
  // ==========================================
  async function processImageFile(file) {
    if (!shieldConfig.shield_enabled || !shieldConfig.policy_ncii || !file.type.startsWith("image/")) {
      return { status: "PASSTHROUGH", file };
    }

    if (processedFilesSet.has(file)) {
      return { status: "ALREADY_PROCESSED", file };
    }

    showToast("CipherGateway: Scanning image in-memory for NCII & PII...", "info", 1800);

    // Bridge 1: Background Service Worker (100% immune to page CSP, Mixed-Content, and PNA restrictions)
    try {
      const base64Data = await fileToBase64(file);
      const bgRes = await sendBackgroundMessage({
        action: "PROCESS_IMAGE",
        filename: file.name,
        mimeType: file.type || "image/png",
        base64Data: base64Data
      });

      if (bgRes && !bgRes.error) {
        if (bgRes.status === "BLOCKED") {
          showToast("Upload Quarantined: Explicit/NCII Content Detected (Zero-Trust Active)", "danger", 5000);
          try {
            if (chrome?.storage?.local) {
              chrome.storage.local.get({ threats_blocked: 0 }, (data) => {
                chrome.storage.local.set({ threats_blocked: (data?.threats_blocked || 0) + 1 });
              });
            }
          } catch (e) {}
          return { status: "BLOCKED", reason: bgRes.reason };
        }

        if (bgRes.status === "ALLOWED") {
          const processedFile = base64ToFile(bgRes.base64Data, file.name, bgRes.mimeType || file.type || "image/png");
          processedFilesSet.add(processedFile);

          if (bgRes.isRedacted && bgRes.redactionCount > 0) {
            const itemLabel = bgRes.redactionCount === 1 ? "1 Sensitive Item" : `${bgRes.redactionCount} Sensitive Items`;
            showToast(`CipherGateway: Card / PII Redacted (${itemLabel} Black-Boxed)`, "shield", 3500);

            try {
              if (chrome?.storage?.local) {
                chrome.storage.local.get({ images_redacted: 0 }, (data) => {
                  chrome.storage.local.set({ images_redacted: (data?.images_redacted || 0) + 1 });
                });
              }
            } catch (e) {}
          } else {
            showToast("CipherGateway: Image Verified Clean (Zero PII Leaks)", "shield", 2000);
          }

          return { status: "ALLOWED", file: processedFile, isRedacted: bgRes.isRedacted };
        }
      }
    } catch (err) {
      // Fall through to Bridge 2 silently without throwing context invalidated warnings
    }

    // Bridge 2: Direct Fetch Fallback
    try {
      const formData = new FormData();
      formData.append("file", file, file.name);

      const res = await fetch("http://127.0.0.1:8000/api/gateway/process-image", {
        method: "POST",
        body: formData
      });

      if (res.status === 403) {
        const errData = await res.json().catch(() => ({}));
        showToast("Upload Quarantined: Explicit/NCII Content Detected (Zero-Trust Active)", "danger", 5000);

        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ threats_blocked: 0 }, (data) => {
              chrome.storage.local.set({ threats_blocked: (data?.threats_blocked || 0) + 1 });
            });
          }
        } catch (e) {}

        return { status: "BLOCKED", reason: errData.reason || "NCII / Explicit Policy Violation" };
      }

      if (res.ok) {
        const isRedacted = res.headers.get("X-Cipher-Redacted") === "true";
        const redactedCount = parseInt(res.headers.get("X-Cipher-Redaction-Count") || "0", 10);
        const blob = await res.blob();
        const processedFile = new File([blob], file.name, { type: file.type || "image/png" });

        processedFilesSet.add(processedFile);

        if (isRedacted && redactedCount > 0) {
          const itemLabel = redactedCount === 1 ? "1 Sensitive Item" : `${redactedCount} Sensitive Items`;
          showToast(`CipherGateway: Card / PII Redacted (${itemLabel} Black-Boxed)`, "shield", 3500);

          try {
            if (chrome?.storage?.local) {
              chrome.storage.local.get({ images_redacted: 0 }, (data) => {
                chrome.storage.local.set({ images_redacted: (data?.images_redacted || 0) + 1 });
              });
            }
          } catch (e) {}
        } else {
          showToast("CipherGateway: Image Verified Clean (Zero PII Leaks)", "shield", 2000);
        }

        return { status: "ALLOWED", file: processedFile, isRedacted };
      }
    } catch (err) {
      console.log("[CipherGateway] Local vision error:", err?.message || err);
    }

    showToast("HTTP 403 Blocked by CipherGateway: Image scan failed or offline (Fail-Closed)", "danger", 5000);
    return { status: "BLOCKED", reason: "HTTP 403 Blocked by CipherGateway: Image scan failed or timed out (Fail-Closed)" };
  }

  const SUPPORTED_TEXT_EXTS = [
    ".env", ".csv", ".log", ".txt", ".json", ".py", ".js", ".ts",
    ".yaml", ".yml", ".md", ".sql", ".ini", ".conf"
  ];
  const MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024;

  function isSupportedTextFile(file) {
    if (!file || !file.name) return false;
    if (file.size <= 0 || file.size > MAX_TEXT_FILE_BYTES) return false;
    if (file.type && file.type.startsWith("image/")) return false;
    const lower = file.name.toLowerCase();
    if (lower === ".env" || lower.startsWith(".env.")) return true;
    return SUPPORTED_TEXT_EXTS.some((ext) => lower.endsWith(ext));
  }

  async function processTextFile(file) {
    if (!shieldConfig.shield_enabled) {
      return { status: "PASSTHROUGH", file };
    }
    if (processedFilesSet.has(file)) {
      return { status: "ALREADY_PROCESSED", file };
    }

    showToast(`CipherGateway: Scanning ${file.name} in-memory for secrets...`, "info", 1800);
    try {
      const rawText = await file.text();
      if (!rawText || rawText.includes("{{CIPHER_")) {
        processedFilesSet.add(file);
        return { status: "CLEAN", file };
      }

      const res = await sendBackgroundMessage({
        action: "PROCESS_FILE",
        filename: file.name,
        mimeType: file.type || "text/plain",
        textContent: rawText,
        maskMode: shieldConfig.ghost_twin_mode ? "synthetic" : "token",
        policies: {
          policy_cards: shieldConfig.policy_cards,
          policy_nid: shieldConfig.policy_nid,
          policy_secrets: shieldConfig.policy_secrets
        }
      });

      if (res && res.status === "BLOCKED") {
        showToast(`Upload Quarantined: ${res.reason || "Prompt Injection inside File"}`, "danger", 5000);
        try {
          if (chrome?.storage?.local) {
            chrome.storage.local.get({ threats_blocked: 0 }, (data) => {
              chrome.storage.local.set({ threats_blocked: (data?.threats_blocked || 0) + 1 });
            });
          }
        } catch (e) {}
        return { status: "BLOCKED", reason: res.reason };
      }

      if (res && typeof res.sanitized_content === "string") {
        if (res.token_map && typeof res.token_map === "object") {
          Object.assign(tabTokenVault, res.token_map);
          updateHudBadge();
        }
        const safeFile = new File([res.sanitized_content], file.name, {
          type: file.type || "text/plain",
          lastModified: Date.now()
        });
        processedFilesSet.add(safeFile);

        const count = Number(res.masking_count || 0);
        if (count > 0) {
          showToast(`CipherGateway: Masked ${count} secret(s) in ${file.name}`, "shield", 3500);
          try {
            if (chrome?.storage?.local) {
              chrome.storage.local.get({ prompts_masked: 0 }, (data) => {
                chrome.storage.local.set({ prompts_masked: (data?.prompts_masked || 0) + count });
              });
            }
          } catch (e) {}
        } else {
          showToast(`CipherGateway: ${file.name} Verified Clean`, "shield", 2000);
        }
        return { status: "ALLOWED", file: safeFile };
      }
    } catch (err) {
      console.log("[CipherGateway] File scan error:", err?.message || err);
    }
    showToast("HTTP 403 Blocked by CipherGateway: File scan failed or timed out (Fail-Closed)", "danger", 5000);
    return { status: "BLOCKED", reason: "HTTP 403 Blocked by CipherGateway: File scan failed or timed out (Fail-Closed)" };
  }

  function isPdfFile(file) {
    if (!file || !file.name) return false;
    return file.type === "application/pdf" || file.name.toLowerCase().endsWith(".pdf");
  }

  function isOfficeFile(file) {
    if (!file || !file.name) return false;
    const low = file.name.toLowerCase();
    return low.endsWith(".docx") || low.endsWith(".xlsx");
  }

  async function processPdfFile(file) {
    if (!shieldConfig.shield_enabled) return { status: "PASSTHROUGH", file };
    if (processedFilesSet.has(file)) return { status: "ALREADY_PROCESSED", file };
    showToast(`CipherGateway: Redacting PDF ${file.name} in-memory...`, "info", 2200);
    try {
      const base64Data = await fileToBase64(file);
      const res = await sendBackgroundMessage({ action: "PROCESS_PDF", filename: file.name, base64Data });
      if (res && res.status === "BLOCKED") {
        showToast(`Upload Quarantined: ${res.reason || "PDF Policy Violation"}`, "danger", 5000);
        return { status: "BLOCKED", reason: res.reason };
      }
      if (res && res.status === "ALLOWED" && res.base64Data) {
        const safeFile = base64ToFile(res.base64Data, file.name, "application/pdf");
        processedFilesSet.add(safeFile);
        showToast(`CipherGateway: PDF ${file.name} Redacted (${res.redactionCount || 0} regions)`, "shield", 3500);
        return { status: "ALLOWED", file: safeFile };
      }
    } catch {}
    showToast("HTTP 403 Blocked by CipherGateway: PDF redactor offline or failed (Fail-Closed)", "danger", 5000);
    return { status: "BLOCKED", reason: "HTTP 403 Blocked by CipherGateway: PDF redactor failed or timed out (Fail-Closed)" };
  }

  async function processOfficeFile(file) {
    if (!shieldConfig.shield_enabled) return { status: "PASSTHROUGH", file };
    if (processedFilesSet.has(file)) return { status: "ALREADY_PROCESSED", file };
    showToast(`CipherGateway: Sanitizing ${file.name} in-memory...`, "info", 2200);
    try {
      const base64Data = await fileToBase64(file);
      const res = await sendBackgroundMessage({
        action: "PROCESS_OFFICE",
        filename: file.name,
        mimeType: file.type || "application/octet-stream",
        base64Data,
        maskMode: shieldConfig.ghost_twin_mode ? "synthetic" : "token"
      });
      if (res && res.status === "BLOCKED") {
        showToast(`Upload Quarantined: ${res.reason || "Prompt Injection in Document"}`, "danger", 5000);
        return { status: "BLOCKED", reason: res.reason };
      }
      if (res && res.status === "ALLOWED" && res.base64Data) {
        if (res.token_map) {
          Object.assign(tabTokenVault, res.token_map);
          updateHudBadge();
        }
        const safeFile = base64ToFile(res.base64Data, file.name, file.type || "application/octet-stream");
        processedFilesSet.add(safeFile);
        showToast(`CipherGateway: Masked ${res.redactionCount || 0} secrets in ${file.name}`, "shield", 3500);
        return { status: "ALLOWED", file: safeFile };
      }
    } catch {}
    showToast("HTTP 403 Blocked by CipherGateway: Office sanitizer offline or failed (Fail-Closed)", "danger", 5000);
    return { status: "BLOCKED", reason: "HTTP 403 Blocked by CipherGateway: Office sanitizer failed or timed out (Fail-Closed)" };
  }

  function markMainSanitized(outFile) {
    if (!outFile) return;
    try {
      window.postMessage(
        {
          source: "CIPHERGATEWAY_ISOLATED",
          type: "CG_MARK_SANITIZED",
          name: String(outFile.name || ""),
          size: Number(outFile.size || 0)
        },
        "*"
      );
    } catch (_e) {}
  }

  async function processIncomingFile(file) {
    if (!file || processedFilesSet.has(file)) {
      return { status: "ALREADY_PROCESSED", file };
    }
    let out = { status: "PASSTHROUGH", file };
    if (file.type && file.type.startsWith("image/") && shieldConfig.policy_ncii) {
      out = await processImageFile(file);
    } else if (isPdfFile(file) && shieldConfig.shield_enabled) {
      out = await processPdfFile(file);
    } else if (isOfficeFile(file) && shieldConfig.shield_enabled) {
      out = await processOfficeFile(file);
    } else if (isSupportedTextFile(file) && shieldConfig.shield_enabled) {
      out = await processTextFile(file);
    }
    if (out && out.file && out.status !== "BLOCKED") {
      markMainSanitized(out.file);
    }
    return out;
  }

  function needsFileInterception(file) {
    if (!file || processedFilesSet.has(file)) return false;
    return (
      (Boolean(file.type && file.type.startsWith("image/")) && shieldConfig.policy_ncii) ||
      ((isPdfFile(file) || isOfficeFile(file) || isSupportedTextFile(file)) && shieldConfig.shield_enabled)
    );
  }

  // 1. Intercept file input change (Paperclip / file upload button)
  document.addEventListener(
    "change",
    async (e) => {
      if (isInternalDispatch) return;
      if (!shieldConfig.shield_enabled) return;
      if (e.target && e.target.tagName === "INPUT" && e.target.type === "file") {
        const files = Array.from(e.target.files || []);
        if (files.length === 0) return;

        if (!files.some(needsFileInterception)) return;

        e.preventDefault();
        e.stopImmediatePropagation();

        const dt = new DataTransfer();
        let anyBlocked = false;

        for (const file of files) {
          if (needsFileInterception(file)) {
            const res = await processIncomingFile(file);
            if (res.status === "BLOCKED") {
              anyBlocked = true;
            } else if (res.file) {
              dt.items.add(res.file);
            }
          } else {
            dt.items.add(file);
          }
        }

        if (anyBlocked) {
          e.target.value = "";
          return;
        }

        isInternalDispatch = true;
        e.target.setAttribute("data-cg-redacted", "1");
        try {
          e.target.files = dt.files;
          e.target.dispatchEvent(new Event("change", { bubbles: true }));
          e.target.dispatchEvent(new Event("input", { bubbles: true }));
        } finally {
          setTimeout(() => {
            isInternalDispatch = false;
            try { e.target.removeAttribute("data-cg-redacted"); } catch (_e) {}
          }, 350);
        }
      }
    },
    true
  );

  // 2. Intercept Paste event (Clipboard image or file paste) on window capture phase
  window.addEventListener(
    "paste",
    async (e) => {
      if (isInternalDispatch) return;
      if (!shieldConfig.shield_enabled) return;
      const clipboardData = e.clipboardData;
      if (!clipboardData) return;

      const items = Array.from(clipboardData.items || []);
      const fileItem = items.find((item) => item.kind === "file");
      const rawFile = fileItem ? fileItem.getAsFile() : (clipboardData.files && clipboardData.files[0]);
      if (!needsFileInterception(rawFile)) return;

      const pasteTarget =
        (typeof e.composedPath === "function" && e.composedPath()[0]) ||
        findPromptInput() ||
        e.target ||
        document.body;

      e.preventDefault();
      e.stopImmediatePropagation();

      const res = await processIncomingFile(rawFile);
      if (res.status === "BLOCKED") return;

      const safeFile = res.file;
      const dt = new DataTransfer();
      dt.items.add(safeFile);

      if (pasteTarget === document.body || pasteTarget === document) {
        const fileInput = findFileInput();
        if (fileInput) {
          try {
            isInternalDispatch = true;
            fileInput.files = dt.files;
            fileInput.dispatchEvent(new Event("change", { bubbles: true }));
            fileInput.dispatchEvent(new Event("input", { bubbles: true }));
          } catch (err) {}
        }
      }

      // Re-dispatch synthetic paste event onto the exact active editor node
      const target = pasteTarget || findPromptInput() || document.body;
      isInternalDispatch = true;
      try {
        const pasteEvt = new ClipboardEvent("paste", {
          bubbles: true,
          cancelable: true,
          composed: true,
          clipboardData: dt
        });
        target.dispatchEvent(pasteEvt);
      } finally {
        setTimeout(() => { isInternalDispatch = false; }, 300);
      }
    },
    true
  );

  // 3. Intercept Drag & Drop (Images + .env / .csv / .log / .txt / .json / code files) on window capture phase
  window.addEventListener(
    "drop",
    async (e) => {
      if (isInternalDispatch) return;
      if (!shieldConfig.shield_enabled) return;
      const dt = e.dataTransfer;
      if (!dt || !dt.files || dt.files.length === 0) return;

      const files = Array.from(dt.files);
      if (!files.some(needsFileInterception)) return;

      e.preventDefault();
      e.stopImmediatePropagation();

      const safeDt = new DataTransfer();
      let anyBlocked = false;

      for (const file of files) {
        if (needsFileInterception(file)) {
          const res = await processIncomingFile(file);
          if (res.status === "BLOCKED") {
            anyBlocked = true;
          } else if (res.file) {
            safeDt.items.add(res.file);
          }
        } else {
          safeDt.items.add(file);
        }
      }

      if (anyBlocked) return;

      const fileInput = findFileInput();
      if (fileInput) {
        try {
          isInternalDispatch = true;
          fileInput.files = safeDt.files;
          fileInput.dispatchEvent(new Event("change", { bubbles: true }));
          fileInput.dispatchEvent(new Event("input", { bubbles: true }));
        } catch (err) {}
      }

      // Re-dispatch synthetic drop event onto the drop target
      const dropTarget = e.target || findPromptInput() || document.body;
      isInternalDispatch = true;
      try {
        const dropEvt = new DragEvent("drop", {
          dataTransfer: safeDt,
          bubbles: true,
          cancelable: true
        });
        dropTarget.dispatchEvent(dropEvt);
      } finally {
        setTimeout(() => { isInternalDispatch = false; }, 300);
      }
    },
    true
  );

  // Initial HUD badge setup & persistence guard against Angular/SPA re-renders
  if (document.body) {
    updateHudBadge();
  } else {
    document.addEventListener("DOMContentLoaded", () => {
      if (document.body) updateHudBadge();
    }, { once: true });
  }
  setInterval(() => {
    if (document.body && !document.getElementById("ciphergateway-hud-pill")) {
      updateHudBadge();
    }
  }, 1500);
  console.log("[CipherGateway] Enterprise Interceptor Active on", window.location.hostname);
})();
