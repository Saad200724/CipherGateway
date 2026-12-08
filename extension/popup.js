// CipherGateway Popup Controller (Manifest V3 - Production Grade)

function updateToggleUI(enabled) {
  const card = document.querySelector(".toggle-card");
  const text = document.getElementById("shieldStatusText");
  const subtext = document.getElementById("shieldSubtext");

  if (text) {
    text.textContent = enabled ? "SHIELD: ON" : "SHIELD: OFF (WARNING)";
    text.style.color = enabled ? "#DAF1DE" : "#F43F5E";
  }
  if (subtext) {
    subtext.textContent = enabled ? "Active DLP & Optical Redaction" : "Firewall Bypassed (Click to Enable)";
  }
  if (card) {
    card.style.borderColor = enabled ? "#235347" : "#F43F5E";
    card.style.backgroundColor = enabled ? "#0B2B26" : "rgba(40, 10, 15, 0.9)";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const shieldToggle = document.getElementById("shieldToggle");
  const statusDot = document.getElementById("statusDot");
  const statusLabel = document.getElementById("statusLabel");
  const promptsCount = document.getElementById("promptsCount");
  const imagesCount = document.getElementById("imagesCount");
  const threatsCount = document.getElementById("threatsCount");
  const dashboardBtn = document.getElementById("dashboardBtn");

  const policyCards = document.getElementById("policyCards");
  const policyNid = document.getElementById("policyNid");
  const policySecrets = document.getElementById("policySecrets");
  const policyNcii = document.getElementById("policyNcii");
  const policyDemask = document.getElementById("policyDemask");
  const ghostTwinMode = document.getElementById("ghostTwinMode");
  const wipeBtn = document.getElementById("wipeBtn");
  let localNodeOnline = false;

  // Load persisted state from chrome.storage.local
  chrome.storage.local.get({
    shield_enabled: true,
    policy_cards: true,
    policy_nid: true,
    policy_secrets: true,
    policy_ncii: true,
    policy_autodemask: true,
    ghost_twin_mode: false,
    prompts_masked: 0,
    images_redacted: 0,
    threats_blocked: 0
  }, (data) => {
    if (shieldToggle) {
      shieldToggle.checked = Boolean(data.shield_enabled);
    }
    updateToggleUI(Boolean(data.shield_enabled));

    if (policyCards) policyCards.checked = Boolean(data.policy_cards);
    if (policyNid) policyNid.checked = Boolean(data.policy_nid);
    if (policySecrets) policySecrets.checked = Boolean(data.policy_secrets);
    if (policyNcii) policyNcii.checked = Boolean(data.policy_ncii);
    if (policyDemask) policyDemask.checked = Boolean(data.policy_autodemask);
    if (ghostTwinMode) ghostTwinMode.checked = Boolean(data.ghost_twin_mode);

    if (promptsCount) promptsCount.textContent = (data.prompts_masked || 0).toLocaleString();
    if (imagesCount) imagesCount.textContent = (data.images_redacted || 0).toLocaleString();
    if (threatsCount) threatsCount.textContent = (data.threats_blocked || 0).toLocaleString();
  });

  // Listen to master toggle changes
  if (shieldToggle) {
    shieldToggle.addEventListener("change", (e) => {
      const isEnabled = e.target.checked;
      chrome.storage.local.set({ shield_enabled: isEnabled });
      updateToggleUI(isEnabled);
    });
  }

  // Listen to policy checkbox changes
  const bindPolicy = (el, storageKey) => {
    if (el) {
      el.addEventListener("change", (e) => {
        chrome.storage.local.set({ [storageKey]: e.target.checked });
      });
    }
  };

  bindPolicy(policyCards, "policy_cards");
  bindPolicy(policyNid, "policy_nid");
  bindPolicy(policySecrets, "policy_secrets");
  bindPolicy(policyNcii, "policy_ncii");
  bindPolicy(policyDemask, "policy_autodemask");
  bindPolicy(ghostTwinMode, "ghost_twin_mode");

  // Check Adaptive Hardware Engine Node Health (Dual Bridge + Browser Edge Fallback)
  const applyHealth = (health) => {
    if (statusDot) statusDot.className = "pulse-dot";
    const mode = (health && health.engine_mode) || "LITE";
    localNodeOnline = mode !== "EDGE";
    if (statusLabel) {
      if (mode === "PRO") {
        statusLabel.textContent = "Engine: PRO (Ollama GPU)";
      } else if (mode === "EDGE") {
        statusLabel.textContent = "Engine: EDGE (Browser-Native)";
      } else {
        statusLabel.textContent = "Engine: LITE (ONNX + NLP)";
      }
    }
  };

  const markOffline = () => {
    localNodeOnline = false;
    if (statusDot) statusDot.className = "pulse-dot";
    if (statusLabel) statusLabel.textContent = "Engine: EDGE (Browser-Native)";
  };

  try {
    chrome.runtime.sendMessage({ action: "CHECK_HEALTH" }, (response) => {
      if (chrome.runtime.lastError || !response || !response.success || !response.data) {
        // Fallback to direct fetch
        fetch("http://127.0.0.1:8000/health")
          .then((res) => res.json())
          .then(applyHealth)
          .catch(markOffline);
      } else {
        applyHealth(response.data);
      }
    });
  } catch (err) {
    fetch("http://127.0.0.1:8000/health")
      .then((res) => res.json())
      .then(applyHealth)
      .catch(markOffline);
  }

  if (wipeBtn) {
    wipeBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ action: "WIPE_VAULT" });
      chrome.storage.local.set({ prompts_masked: 0, images_redacted: 0, threats_blocked: 0 });
      if (promptsCount) promptsCount.textContent = "0";
      if (imagesCount) imagesCount.textContent = "0";
      if (threatsCount) threatsCount.textContent = "0";
    });
  }

  // Open Web Dashboard Monitor (Local SOC when online, else hosted Web App)
  if (dashboardBtn) {
    dashboardBtn.addEventListener("click", () => {
      chrome.tabs.create({ url: localNodeOnline ? "http://127.0.0.1:8000/" : "https://cipher-gateway.nelbox.app/" });
    });
  }
});
