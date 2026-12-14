/* ==========================================================================
   File Integrity Verification System (FIVS) - Shared Client Utilities & Charts
   ========================================================================== */

(function () {
  "use strict";

  // Mobile sidebar toggle
  const sidebarToggle = document.getElementById("sidebarToggleBtn");
  const sidebarEl = document.getElementById("fivsSidebar");
  if (sidebarToggle && sidebarEl) {
    sidebarToggle.addEventListener("click", () => {
      sidebarEl.classList.toggle("show");
    });
    document.addEventListener("click", (evt) => {
      if (
        window.innerWidth < 992 &&
        sidebarEl.classList.contains("show") &&
        !sidebarEl.contains(evt.target) &&
        !sidebarToggle.contains(evt.target)
      ) {
        sidebarEl.classList.remove("show");
      }
    });
  }

  // Toast feedback utility
  window.showFivsToast = function (message, variant = "info") {
    const container = document.getElementById("fivsToastContainer");
    if (!container) return;
    const colorMap = {
      success: "border-success text-bg-dark",
      danger: "border-danger text-bg-dark",
      warning: "border-warning text-bg-dark",
      info: "border-primary text-bg-dark",
    };
    const toastEl = document.createElement("div");
    toastEl.className = `toast align-items-center ${colorMap[variant] || colorMap.info} border`;
    toastEl.setAttribute("role", "alert");
    toastEl.innerHTML = `
      <div class="d-flex">
        <div class="toast-body small">${escapeHtml(message)}</div>
        <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
      </div>
    `;
    container.appendChild(toastEl);
    const toast = new bootstrap.Toast(toastEl, { delay: 3800 });
    toast.show();
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
  };

  window.escapeHtml = function (str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  };

  window.copyTextToClipboard = async function (text, label = "Hash") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      window.showFivsToast(`${label} copied to clipboard.`, "success");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      window.showFivsToast(`${label} copied to clipboard.`, "success");
    }
  };

  // Dashboard Integrity Doughnut Chart initialization
  window.initIntegrityChart = function (canvasId, counts) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || typeof Chart === "undefined") return null;

    const total =
      (counts.verified || 0) +
      (counts.modified || 0) +
      (counts.missing || 0) +
      (counts.newFiles || 0);

    const hasData = total > 0;
    const dataValues = hasData
      ? [counts.verified, counts.modified, counts.missing, counts.newFiles]
      : [1];
    const labels = hasData
      ? ["Verified (Unchanged)", "Modified", "Missing", "Newly Added"]
      : ["No Verification Data Yet"];
    const bgColors = hasData
      ? ["#10b981", "#f59e0b", "#ef4444", "#3b82f6"]
      : ["rgba(148, 163, 184, 0.2)"];

    return new Chart(canvas, {
      type: "doughnut",
      data: {
        labels,
        datasets: [
          {
            data: dataValues,
            backgroundColor: bgColors,
            borderColor: "#111827",
            borderWidth: 3,
            hoverOffset: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: "#cbd5e1",
              padding: 16,
              usePointStyle: true,
              pointStyle: "circle",
              font: { size: 12 },
            },
          },
          tooltip: {
            backgroundColor: "#0f172a",
            borderColor: "rgba(148,163,184,0.3)",
            borderWidth: 1,
            titleColor: "#f8fafc",
            bodyColor: "#cbd5e1",
            callbacks: {
              label: function (ctx) {
                if (!hasData) return " Run a verification scan to populate metrics";
                const val = ctx.parsed || 0;
                const pct = total ? ((val / total) * 100).toFixed(1) : "0.0";
                return ` ${ctx.label}: ${val} (${pct}%)`;
              },
            },
          },
        },
      },
    });
  };

  // Interactive Local Filesystem Browser Modal
  let browserState = {
    mode: "folder", // "folder" | "files"
    currentPath: "",
    selectedFiles: new Set(),
    onConfirm: null,
  };

  async function loadBrowsePath(targetPath = "") {
    const listEl = document.getElementById("browserEntriesList");
    const pathInput = document.getElementById("browserCurrentPathInput");
    const rootsContainer = document.getElementById("browserDriveRoots");
    const errEl = document.getElementById("browserErrorBox");
    if (!listEl) return;

    errEl.classList.add("d-none");
    listEl.innerHTML = `<div class="p-3 text-secondary small">Loading directory contents...</div>`;

    try {
      const qs = targetPath ? `?path=${encodeURIComponent(targetPath)}` : "";
      const resp = await fetch(`/api/browse${qs}`);
      const data = await resp.json();
      if (!resp.ok) {
        errEl.textContent = data.error || "Unable to browse directory.";
        errEl.classList.remove("d-none");
        listEl.innerHTML = "";
        return;
      }

      browserState.currentPath = data.current_path;
      pathInput.value = data.current_path;

      // Drive roots & quick shortcuts
      let rootsHtml = `<button type="button" class="btn btn-xs btn-outline-info btn-sm py-0 px-2" data-nav="${escapeHtml(data.sample_path)}">Sample Lab Files</button>`;
      rootsHtml += `<button type="button" class="btn btn-xs btn-outline-secondary btn-sm py-0 px-2" data-nav="${escapeHtml(data.workspace_path)}">Project Root</button>`;
      (data.roots || []).forEach((r) => {
        rootsHtml += `<button type="button" class="btn btn-xs btn-outline-secondary btn-sm py-0 px-2" data-nav="${escapeHtml(r)}">${escapeHtml(r)}</button>`;
      });
      rootsContainer.innerHTML = rootsHtml;
      rootsContainer.querySelectorAll("button[data-nav]").forEach((btn) => {
        btn.addEventListener("click", () => loadBrowsePath(btn.getAttribute("data-nav")));
      });

      const items = [];
      if (data.parent_path) {
        items.push(`
          <div class="fivs-browser-item text-info" data-dir="${escapeHtml(data.parent_path)}">
            <span><strong>..</strong> (Parent Directory)</span>
            <span class="badge bg-secondary-subtle text-light">UP</span>
          </div>
        `);
      }

      (data.directories || []).forEach((d) => {
        items.push(`
          <div class="fivs-browser-item" data-dir="${escapeHtml(d.path)}">
            <span class="text-warning">&#128193; ${escapeHtml(d.name)}</span>
            <span class="text-secondary small">Folder</span>
          </div>
        `);
      });

      (data.files || []).forEach((f) => {
        const checked = browserState.selectedFiles.has(f.path) ? "checked" : "";
        const checkboxHtml =
          browserState.mode === "files"
            ? `<input type="checkbox" class="form-check-input me-2 browser-file-cb" value="${escapeHtml(f.path)}" ${checked}>`
            : "";
        items.push(`
          <div class="fivs-browser-item browser-file-row" data-file="${escapeHtml(f.path)}">
            <span class="d-flex align-items-center text-light">
              ${checkboxHtml}
              <span>&#128196; ${escapeHtml(f.name)}</span>
            </span>
            <span class="text-secondary small">${escapeHtml(f.size_human)}</span>
          </div>
        `);
      });

      listEl.innerHTML =
        items.length > 0
          ? items.join("")
          : `<div class="p-3 text-secondary small">This directory is empty.</div>`;

      listEl.querySelectorAll("[data-dir]").forEach((row) => {
        row.addEventListener("click", () => loadBrowsePath(row.getAttribute("data-dir")));
      });

      if (browserState.mode === "files") {
        listEl.querySelectorAll(".browser-file-row").forEach((row) => {
          row.addEventListener("click", (evt) => {
            const cb = row.querySelector(".browser-file-cb");
            if (!cb) return;
            if (evt.target !== cb) cb.checked = !cb.checked;
            if (cb.checked) browserState.selectedFiles.add(cb.value);
            else browserState.selectedFiles.delete(cb.value);
            updateBrowserSelectionCount();
          });
        });
      }
      updateBrowserSelectionCount();
    } catch (err) {
      errEl.textContent = "Failed to communicate with local file browser API.";
      errEl.classList.remove("d-none");
    }
  }

  function updateBrowserSelectionCount() {
    const infoEl = document.getElementById("browserSelectionHint");
    if (!infoEl) return;
    if (browserState.mode === "folder") {
      infoEl.textContent = `Current folder will be selected: ${browserState.currentPath}`;
    } else {
      infoEl.textContent = `${browserState.selectedFiles.size} file(s) selected`;
    }
  }

  window.openPathBrowser = function ({ mode = "folder", initialPath = "", onConfirm }) {
    const modalEl = document.getElementById("fivsPathBrowserModal");
    if (!modalEl) return;
    browserState.mode = mode;
    browserState.selectedFiles = new Set();
    browserState.onConfirm = onConfirm;

    const titleEl = document.getElementById("browserModalTitle");
    if (titleEl) {
      titleEl.textContent =
        mode === "folder" ? "Select Target Directory" : "Select One or More Files";
    }

    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    modal.show();
    loadBrowsePath(initialPath);
  };

  document.addEventListener("DOMContentLoaded", () => {
    const goBtn = document.getElementById("browserGoPathBtn");
    const pathInput = document.getElementById("browserCurrentPathInput");
    const confirmBtn = document.getElementById("browserConfirmSelectionBtn");
    const modalEl = document.getElementById("fivsPathBrowserModal");

    if (goBtn && pathInput) {
      goBtn.addEventListener("click", () => loadBrowsePath(pathInput.value.trim()));
      pathInput.addEventListener("keydown", (evt) => {
        if (evt.key === "Enter") {
          evt.preventDefault();
          loadBrowsePath(pathInput.value.trim());
        }
      });
    }

    if (confirmBtn && modalEl) {
      confirmBtn.addEventListener("click", () => {
        if (typeof browserState.onConfirm === "function") {
          if (browserState.mode === "folder") {
            browserState.onConfirm([browserState.currentPath]);
          } else {
            const chosen = Array.from(browserState.selectedFiles);
            if (chosen.length === 0) {
              window.showFivsToast("Select at least one file.", "warning");
              return;
            }
            browserState.onConfirm(chosen);
          }
        }
        bootstrap.Modal.getOrCreateInstance(modalEl).hide();
      });
    }
  });
})();
