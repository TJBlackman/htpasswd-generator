const algorithmSelect = document.getElementById("algorithm");
const copyButton = document.getElementById("copy-button");
const result = document.getElementById("result");
const copyStatus = document.getElementById("copy-status");

function syncAlgorithmCards() {
  const cards = document.querySelectorAll(".algorithm-card");
  for (const card of cards) {
    const isActive = card.dataset.algorithm === algorithmSelect.value;
    card.classList.toggle("active", isActive);
  }
}

async function copyResult() {
  if (!result.value) {
    return;
  }

  try {
    await navigator.clipboard.writeText(result.value);
    copyStatus.textContent = "Copied the generated htpasswd line to the clipboard.";
  } catch (error) {
    result.focus();
    result.select();
    copyStatus.textContent = "Clipboard access failed. The output is selected so you can copy it manually.";
  }
}

if (algorithmSelect) {
  syncAlgorithmCards();
  algorithmSelect.addEventListener("change", syncAlgorithmCards);
}

if (copyButton) {
  copyButton.addEventListener("click", copyResult);
}
