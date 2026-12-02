/* URL reputation checks via POST /api/url/analyze with polling-style refresh for pending results. */
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("url-form");
  if (!form) return;
  const result = document.getElementById("url-result");
  const submitBtn = document.getElementById("url-submit");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const url = form.elements.url.value.trim();
    if (!url) return toast("Enter a URL first.", "error");
    setBusy(submitBtn, true);
    try {
      const row = await apiFetch("/api/url/analyze", { method: "POST", body: { url } });
      renderResult(row);
      loadRecent();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      setBusy(submitBtn, false, "Check URL");
    }
  });

  function renderResult(row) {
    const stat = (label, value, cls = "") => el("div", { class: "col-4" },
      el("div", { class: "stat-label", text: label }),
      el("div", { class: `stat-value ${cls}`, text: String(value) }));

    const children = [
      el("div", { class: "d-flex justify-content-between align-items-start mb-3" },
        el("div", { class: "text-break small text-secondary", text: row.url }),
        el("span", { class: `badge-threat rep-${row.reputation}`, text: row.reputation })),
      el("div", { class: "row g-3 text-center mb-3" },
        stat("Malicious", row.malicious, row.malicious ? "text-danger" : ""),
        stat("Suspicious", row.suspicious, row.suspicious ? "text-warn" : ""),
        stat("Harmless", row.harmless, "text-safe")),
      el("div", { class: "small text-secondary" }, `Status: ${row.status}. ${row.message || ""}`),
    ];

    if (row.status === "pending") {
      const refresh = el("button", { class: "btn btn-sm btn-outline-accent mt-3", type: "button", text: "Refresh result" });
      refresh.addEventListener("click", async () => {
        setBusy(refresh, true);
        try {
          const updated = await apiFetch(`/api/url/${row.id}/refresh`, { method: "POST" });
          renderResult(updated);
          loadRecent();
        } catch (err) {
          toast(err.message, "error");
          setBusy(refresh, false, "Refresh result");
        }
      });
      children.push(refresh);
    }
    result.replaceChildren(el("div", { class: "p-3 rounded-3", style: "background: var(--panel-2)" }, ...children));
  }

  async function loadRecent() {
    const tbody = document.getElementById("recent-urls");
    try {
      const data = await apiFetch("/api/urls");
      if (!data.items.length) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: "3", class: "text-center text-secondary py-3", text: "No checks yet." })));
        return;
      }
      tbody.replaceChildren(...data.items.map((r) => el("tr", {},
        el("td", { class: "text-break small", text: r.url }),
        el("td", {}, el("span", { class: `badge-threat rep-${r.reputation}`, text: r.reputation })),
        el("td", { class: "small text-secondary", text: r.status }))));
    } catch (err) {
      toast(err.message, "error");
    }
  }

  loadRecent();
});
