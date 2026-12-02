/* Analyst feedback on a verdict, posted to POST /api/scans/<id>/feedback. */
document.addEventListener("DOMContentLoaded", () => {
  const card = document.getElementById("feedback-card");
  if (!card) return;
  const scanId = card.dataset.scanId;
  const wrongOptions = document.getElementById("wrong-options");

  const submit = async (agrees, expected = null) => {
    try {
      await apiFetch(`/api/scans/${scanId}/feedback`, {
        method: "POST",
        body: { agrees, expected_classification: expected },
      });
      toast("Thanks, your feedback was saved.");
      window.location.reload();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  card.querySelector('[data-agree="true"]').addEventListener("click", () => {
    wrongOptions.classList.add("d-none");
    submit(true);
  });
  card.querySelector('[data-agree="false"]').addEventListener("click", () => {
    wrongOptions.classList.remove("d-none");
  });
  document.getElementById("save-wrong").addEventListener("click", () => {
    const expected = document.getElementById("expected").value || null;
    submit(false, expected);
  });
});
