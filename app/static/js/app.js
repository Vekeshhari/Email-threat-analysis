/* Shared client helpers: CSRF-aware fetch, toasts, safe DOM construction. */
(function () {
  "use strict";
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  window.csrfToken = () => (csrfMeta ? csrfMeta.content : "");

  // Sends JSON or FormData, attaches the CSRF token, and throws Error(message) on failure.
  window.apiFetch = async function apiFetch(url, options = {}) {
    const headers = { Accept: "application/json", "X-CSRFToken": window.csrfToken(), ...(options.headers || {}) };
    let body = options.body;
    if (body && !(body instanceof FormData) && typeof body !== "string") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const response = await fetch(url, { credentials: "same-origin", ...options, headers, body });
    let data = {};
    try { data = await response.json(); } catch (_) { /* response had no JSON body */ }
    if (!response.ok) throw new Error(data.error || `Request failed (HTTP ${response.status})`);
    return data;
  };

  // Build DOM nodes without innerHTML so untrusted text can never execute as markup.
  window.el = function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  };

  window.threatBadge = (classification) =>
    el("span", { class: `badge-threat threat-${classification}`, text: classification });

  window.toast = function toast(message, type = "success") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const bg = type === "error" ? "danger" : type;
    const node = el("div", { class: `toast align-items-center text-bg-${bg} border-0 show`, role: "alert" },
      el("div", { class: "d-flex" }, el("div", { class: "toast-body", text: message })));
    container.append(node);
    setTimeout(() => node.remove(), 4500);
  };

  window.setBusy = function setBusy(button, busy, idleLabel) {
    if (!button) return;
    if (busy) {
      button.dataset.label = button.textContent;
      button.disabled = true;
      button.replaceChildren(el("span", { class: "spinner-border spinner-border-sm me-2", role: "status" }), "Working…");
    } else {
      button.disabled = false;
      button.textContent = idleLabel || button.dataset.label || "Submit";
    }
  };

  const toggle = document.getElementById("sidebarToggle");
  const sidebar = document.getElementById("sidebar");
  if (toggle && sidebar) toggle.addEventListener("click", () => sidebar.classList.toggle("open"));
})();
