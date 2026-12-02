/* Triggers POST /api/mailhog/sync and summarises new messages and any errors. */
document.addEventListener("DOMContentLoaded", () => {
  const button = document.getElementById("sync-btn");
  if (!button) return;
  const summary = document.getElementById("sync-summary");
  const tbody = document.getElementById("sync-body");

  button.addEventListener("click", async () => {
    setBusy(button, true);
    try {
      const data = await apiFetch("/api/mailhog/sync", { method: "POST" });
      summary.textContent = `Fetched ${data.fetched} · analysed ${data.processed.length} new · ` +
        `${data.duplicates} already processed · ${data.errors.length} error(s).`;
      if (!data.processed.length) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: "5", class: "text-center text-secondary py-4", text: "No new messages to analyse." })));
      } else {
        tbody.replaceChildren(...data.processed.map((m) => el("tr", {},
          el("td", { class: "small text-break", text: m.message_id }),
          el("td", { class: "text-break", text: m.sender }),
          el("td", { class: "text-break", text: m.subject || "(no subject)" }),
          el("td", {}, threatBadge(m.classification)),
          el("td", {}, el("a", { href: `/history/${m.scan_id}`, text: "Report" })))));
      }
      if (data.errors.length) toast(`${data.errors.length} message(s) could not be analysed.`, "error");
      else toast("Sync complete.");
    } catch (err) {
      toast(err.message, "error");
    } finally {
      setBusy(button, false, "⟳ Sync & analyse");
    }
  });
});
