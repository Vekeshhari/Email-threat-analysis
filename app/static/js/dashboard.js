/* Loads live statistics from /api/dashboard/stats and renders charts and the recent-scan table. */
document.addEventListener("DOMContentLoaded", async () => {
  const distCanvas = document.getElementById("distChart");
  if (!distCanvas) return;

  try {
    const stats = await apiFetch("/api/dashboard/stats");
    const totals = stats.totals;

    document.querySelectorAll("[data-stat]").forEach((node) => {
      const key = node.dataset.stat;
      node.textContent = key === "malicious_urls" ? stats.malicious_urls : (totals[key] ?? 0);
    });

    renderDistribution(totals);
    renderTimeline(stats.timeline);
    renderRecent(stats.recent);
  } catch (err) {
    toast(err.message, "error");
  }
});

function renderDistribution(totals) {
  const hasData = totals.total > 0;
  document.getElementById("distChart").classList.toggle("d-none", !hasData);
  document.getElementById("dist-empty").classList.toggle("d-none", hasData);
  if (!hasData) return;
  new Chart(document.getElementById("distChart"), {
    type: "doughnut",
    data: {
      labels: ["Safe", "Suspicious", "Spoofed", "Malicious"],
      datasets: [{
        data: [totals.safe, totals.suspicious, totals.spoofed, totals.malicious],
        backgroundColor: ["#22c55e", "#f59e0b", "#a855f7", "#ef4444"],
        borderWidth: 0,
      }],
    },
    options: {
      maintainAspectRatio: false,
      cutout: "68%",
      plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", padding: 16 } } },
    },
  });
}

function renderTimeline(timeline) {
  new Chart(document.getElementById("timelineChart"), {
    type: "line",
    data: {
      labels: timeline.map((d) => d.date.slice(5)),
      datasets: [{
        label: "Emails analysed",
        data: timeline.map((d) => d.count),
        borderColor: "#22d3ee",
        backgroundColor: "rgba(34,211,238,.15)",
        fill: true,
        tension: 0.35,
        pointRadius: 3,
      }],
    },
    options: {
      maintainAspectRatio: false,
      scales: {
        x: { ticks: { color: "#8a9bb8" }, grid: { color: "rgba(34,48,79,.5)" } },
        y: { beginAtZero: true, ticks: { color: "#8a9bb8", precision: 0 }, grid: { color: "rgba(34,48,79,.5)" } },
      },
      plugins: { legend: { labels: { color: "#cbd5e1" } } },
    },
  });
}

function renderRecent(rows) {
  const body = document.getElementById("recent-body");
  if (!rows.length) {
    body.replaceChildren(el("tr", {}, el("td", { colspan: "6", class: "text-center text-secondary py-4", text: "No scans yet." })));
    return;
  }
  body.replaceChildren(...rows.map((r) => el("tr", {},
    el("td", {}, el("a", { href: `/history/${r.id}`, text: `#${r.id}` })),
    el("td", { class: "text-break", text: r.sender }),
    el("td", { class: "text-break", text: r.subject || "(no subject)" }),
    el("td", {}, threatBadge(r.classification)),
    el("td", { text: String(r.risk_score) }),
    el("td", { class: "small text-secondary", text: new Date(r.created_at).toLocaleString() }),
  )));
}
