/* Paginated, searchable, sortable scan history backed by GET /api/scans. */
document.addEventListener("DOMContentLoaded", () => {
  const body = document.getElementById("scan-body");
  if (!body) return;

  const state = { q: "", classification: "", sort: "created_at", order: "desc", page: 1, per_page: 10 };
  const search = document.getElementById("search");
  const filter = document.getElementById("filter-class");
  const pageInfo = document.getElementById("page-info");
  const resultCount = document.getElementById("result-count");
  const prev = document.getElementById("prev-page");
  const next = document.getElementById("next-page");
  let totalPages = 1;
  let debounce;

  async function load() {
    body.replaceChildren(el("tr", {}, el("td", { colspan: "8", class: "text-center text-secondary py-4", text: "Loading…" })));
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(state)) {
      if (value !== "" && value !== null) params.set(key, value);
    }
    try {
      const data = await apiFetch(`/api/scans?${params.toString()}`);
      totalPages = data.pages;
      render(data);
    } catch (err) {
      body.replaceChildren(el("tr", {}, el("td", { colspan: "8", class: "text-danger py-4", text: err.message })));
    }
  }

  function render(data) {
    resultCount.textContent = `${data.total} result${data.total === 1 ? "" : "s"}`;
    pageInfo.textContent = `Page ${data.page} of ${data.pages}`;
    prev.disabled = data.page <= 1;
    next.disabled = data.page >= data.pages;

    if (!data.items.length) {
      body.replaceChildren(el("tr", {}, el("td", { colspan: "8", class: "text-center text-secondary py-4", text: "No scans match your filters." })));
      return;
    }
    body.replaceChildren(...data.items.map((row) => el("tr", {},
      el("td", { text: `#${row.id}` }),
      el("td", { class: "text-break", text: row.sender }),
      el("td", { class: "text-break", text: row.subject || "(no subject)" }),
      el("td", {}, threatBadge(row.classification)),
      el("td", { text: String(row.risk_score) }),
      el("td", { text: String(row.issue_count) }),
      el("td", { class: "small text-secondary", text: new Date(row.created_at).toLocaleString() }),
      el("td", { class: "text-end text-nowrap" },
        el("a", { class: "btn btn-sm btn-outline-accent me-1", href: `/history/${row.id}`, text: "Report" }),
        el("button", { class: "btn btn-sm btn-outline-danger", type: "button", "data-delete": row.id, text: "Delete" })),
    )));
  }

  body.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-delete]");
    if (!button) return;
    if (!window.confirm("Delete this scan and its report? This cannot be undone.")) return;
    try {
      await apiFetch(`/api/scans/${button.dataset.delete}`, { method: "DELETE" });
      toast("Scan deleted.");
      load();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  search.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => { state.q = search.value.trim(); state.page = 1; load(); }, 300);
  });
  filter.addEventListener("change", () => { state.classification = filter.value; state.page = 1; load(); });

  document.querySelectorAll("th[data-sort]").forEach((th) => th.addEventListener("click", () => {
    const field = th.dataset.sort;
    state.order = state.sort === field && state.order === "desc" ? "asc" : "desc";
    state.sort = field;
    state.page = 1;
    load();
  }));

  prev.addEventListener("click", () => { if (state.page > 1) { state.page -= 1; load(); } });
  next.addEventListener("click", () => { if (state.page < totalPages) { state.page += 1; load(); } });

  load();
});
