/* Submits an .eml upload or manual message to the JSON API, then opens the investigation report. */
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("analyze-form");
  if (!form) return;

  const fileInput = document.getElementById("eml_file");
  const fileName = document.getElementById("file-name");
  const alertBox = document.getElementById("analyze-alert");
  const submitBtn = document.getElementById("analyze-submit");
  const uploadSection = document.getElementById("upload-section");
  const manualSection = document.getElementById("manual-section");

  const currentMode = () => form.elements.mode.value;

  form.querySelectorAll('input[name="mode"]').forEach((radio) => radio.addEventListener("change", () => {
    const manual = currentMode() === "manual";
    uploadSection.classList.toggle("d-none", manual);
    manualSection.classList.toggle("d-none", !manual);
    alertBox.classList.add("d-none");
  }));

  fileInput.addEventListener("change", () => {
    const file = fileInput.files[0];
    fileName.textContent = file ? `${file.name} (${Math.ceil(file.size / 1024)} KB)` : "Choose a .eml file (max 5 MB)";
  });

  const showError = (message) => {
    alertBox.textContent = message;
    alertBox.classList.remove("d-none");
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    alertBox.classList.add("d-none");

    let payload;
    if (currentMode() === "upload") {
      if (!fileInput.files.length) return showError("Choose an .eml file to upload.");
      payload = new FormData();
      payload.append("eml_file", fileInput.files[0]);
    } else {
      payload = {
        sender: form.elements.sender.value.trim(),
        subject: form.elements.subject.value.trim(),
        body: form.elements.body.value,
      };
      if (!payload.sender) return showError("Enter the sender email address.");
    }

    setBusy(submitBtn, true);
    try {
      const result = await apiFetch("/api/email/analyze", { method: "POST", body: payload });
      toast(`Analysis complete: ${result.classification}`, result.classification === "safe" ? "success" : "info");
      window.location.href = `/history/${result.scan_id}`;
    } catch (err) {
      showError(err.message);
      setBusy(submitBtn, false, "Run analysis");
    }
  });
});
