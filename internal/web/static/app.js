const copyButton = document.getElementById("copy-button");
const result = document.getElementById("result");
const copyStatus = document.getElementById("copy-status");
const algoHint = document.getElementById("algo-hint");
const bcryptSettings = document.getElementById("bcrypt-settings");
const sha2Settings = document.getElementById("sha2-settings");

function checkedPill() {
  return document.querySelector('.pill-group input[type="radio"]:checked');
}

function syncPills() {
  for (const label of document.querySelectorAll(".pill")) {
    const radio = label.querySelector('input[type="radio"]');
    label.classList.toggle("active", radio && radio.checked);
  }
}

function syncSettings() {
  const radio = checkedPill();
  const settings = radio ? radio.dataset.settings : "";
  bcryptSettings.classList.toggle("visible", settings === "bcrypt");
  sha2Settings.classList.toggle("visible", settings === "sha2");
}

function syncHint() {
  const radio = checkedPill();
  algoHint.textContent = radio ? radio.dataset.hint || "" : "";
}

function syncAll() {
  syncPills();
  syncSettings();
  syncHint();
}

async function copyResult() {
  if (!result.value) return;
  try {
    await navigator.clipboard.writeText(result.value);
    copyStatus.textContent = "Copied to clipboard.";
  } catch {
    result.focus();
    result.select();
    copyStatus.textContent =
      "Clipboard access failed — output is selected so you can copy manually.";
  }
}

for (const radio of document.querySelectorAll(
  '.pill-group input[type="radio"]',
)) {
  radio.addEventListener("change", syncAll);
}

if (copyButton) {
  copyButton.addEventListener("click", copyResult);
}

syncAll();
