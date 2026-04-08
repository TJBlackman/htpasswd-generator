const STORAGE_KEY = "htpasswd-generator:form-state";
const DEFAULT_STATE = {
  username: "",
  algorithm: "bcrypt",
  bcrypt_cost: 10,
  sha2_rounds: 5000,
};

const BCRYPT_RANGE = { min: 4, max: 17 };
const SHA2_RANGE = { min: 1000, max: 999999999 };
const VALID_ALGORITHMS = new Set([
  "bcrypt",
  "apr1",
  "sha1",
  "sha256c",
  "sha512c",
]);

const form = document.getElementById("generator-form");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const bcryptCostInput = document.getElementById("bcrypt_cost");
const sha2RoundsInput = document.getElementById("sha2_rounds");
const algorithmRadios = document.querySelectorAll(
  '.pill-group input[type="radio"]',
);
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

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function parseBoundedInteger(value, min, max) {
  if (typeof value === "number" && Number.isInteger(value)) {
    return value >= min && value <= max ? value : null;
  }

  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return null;
  }

  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    return null;
  }

  return parsed;
}

function sanitizeState(partial) {
  const state = {};
  if (!partial || typeof partial !== "object" || Array.isArray(partial)) {
    return state;
  }

  if (hasOwn(partial, "username") && typeof partial.username === "string") {
    state.username = partial.username;
  }

  if (
    hasOwn(partial, "algorithm") &&
    typeof partial.algorithm === "string" &&
    VALID_ALGORITHMS.has(partial.algorithm)
  ) {
    state.algorithm = partial.algorithm;
  }

  const bcryptCost = parseBoundedInteger(
    partial.bcrypt_cost,
    BCRYPT_RANGE.min,
    BCRYPT_RANGE.max,
  );
  if (bcryptCost !== null) {
    state.bcrypt_cost = bcryptCost;
  }

  const sha2Rounds = parseBoundedInteger(
    partial.sha2_rounds,
    SHA2_RANGE.min,
    SHA2_RANGE.max,
  );
  if (sha2Rounds !== null) {
    state.sha2_rounds = sha2Rounds;
  }

  return state;
}

function readQueryState() {
  const params = new URLSearchParams(window.location.search);
  const partial = {};

  if (params.has("username")) {
    partial.username = params.get("username") ?? "";
  }
  if (params.has("algorithm")) {
    partial.algorithm = params.get("algorithm");
  }
  if (params.has("bcrypt_cost")) {
    partial.bcrypt_cost = params.get("bcrypt_cost");
  }
  if (params.has("sha2_rounds")) {
    partial.sha2_rounds = params.get("sha2_rounds");
  }

  return sanitizeState(partial);
}

function readLocalStorageState() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return {};
    }

    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      window.localStorage.removeItem(STORAGE_KEY);
      return {};
    }

    return sanitizeState(parsed);
  } catch {
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {}
    return {};
  }
}

function resolveEffectiveState(localState, queryState) {
  return {
    username: localState.username ?? queryState.username ?? DEFAULT_STATE.username,
    algorithm:
      localState.algorithm ?? queryState.algorithm ?? DEFAULT_STATE.algorithm,
    bcrypt_cost:
      localState.bcrypt_cost ??
      queryState.bcrypt_cost ??
      DEFAULT_STATE.bcrypt_cost,
    sha2_rounds:
      localState.sha2_rounds ??
      queryState.sha2_rounds ??
      DEFAULT_STATE.sha2_rounds,
  };
}

function normalizeState(partial) {
  return resolveEffectiveState(sanitizeState(partial), {});
}

function applyStateToForm(state) {
  if (usernameInput) {
    usernameInput.value = state.username;
  }

  for (const radio of algorithmRadios) {
    radio.checked = radio.value === state.algorithm;
  }

  if (bcryptCostInput) {
    bcryptCostInput.value = String(state.bcrypt_cost);
  }

  if (sha2RoundsInput) {
    sha2RoundsInput.value = String(state.sha2_rounds);
  }

  syncAll();
}

function serializeStateFromForm() {
  return normalizeState({
    username: usernameInput ? usernameInput.value : DEFAULT_STATE.username,
    algorithm: checkedPill()?.value ?? DEFAULT_STATE.algorithm,
    bcrypt_cost: bcryptCostInput
      ? bcryptCostInput.value
      : DEFAULT_STATE.bcrypt_cost,
    sha2_rounds: sha2RoundsInput
      ? sha2RoundsInput.value
      : DEFAULT_STATE.sha2_rounds,
  });
}

function writeLocalStorageState(state) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {}
}

function writeQueryState(state) {
  const url = new URL(window.location.href);
  const params = new URLSearchParams();

  if (state.username !== "") {
    params.set("username", state.username);
  }
  params.set("algorithm", state.algorithm);
  params.set("bcrypt_cost", String(state.bcrypt_cost));
  params.set("sha2_rounds", String(state.sha2_rounds));

  url.search = params.toString();
  window.history.replaceState(null, "", url);
}

function persistCurrentState() {
  const state = serializeStateFromForm();
  writeLocalStorageState(state);
  writeQueryState(state);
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

function handleFieldInput() {
  persistCurrentState();
}

function handleAlgorithmChange() {
  syncAll();
  persistCurrentState();
}

function hydrateState() {
  const queryState = readQueryState();
  const localState = readLocalStorageState();
  const state = resolveEffectiveState(localState, queryState);

  applyStateToForm(state);
  writeLocalStorageState(state);
  writeQueryState(state);
}

if (form) {
  hydrateState();
}

if (usernameInput) {
  usernameInput.addEventListener("input", handleFieldInput);
}

if (passwordInput) {
  passwordInput.autocomplete = "new-password";
}

if (bcryptCostInput) {
  bcryptCostInput.addEventListener("input", handleFieldInput);
}

if (sha2RoundsInput) {
  sha2RoundsInput.addEventListener("input", handleFieldInput);
}

for (const radio of algorithmRadios) {
  radio.addEventListener("change", handleAlgorithmChange);
}

if (copyButton) {
  copyButton.addEventListener("click", copyResult);
}

syncAll();
