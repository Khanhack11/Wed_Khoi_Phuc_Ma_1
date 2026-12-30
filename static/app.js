let lastGeneratedCodes = [];
let currentUsername = "";
let pendingReauthAction = null; // "regenerate" | "revoke"

const $ = (id) => document.getElementById(id);

function showToast(message, isError = false) {
  const el = $("toast");
  el.textContent = message;
  el.className = `toast ${isError ? "toast-error" : "toast-success"}`;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 6000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.detail || `Lỗi HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("vi-VN");
}

function statusBadge(status) {
  const labels = {
    active: "Khả dụng",
    used: "Đã dùng",
    revoked: "Đã thu hồi",
    expired: "Hết hạn",
  };
  return `<span class="badge badge-${status}">${labels[status] || status}</span>`;
}

// --- Tabs ---
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.dataset.tab;
    if (target === "login") $("form-login").classList.add("active");
    if (target === "register") $("form-register").classList.add("active");
    if (target === "recover") $("panel-recover").classList.add("active");
  });
});

// --- Session & UI state ---
async function refreshDashboard() {
  const [codesData, logsData] = await Promise.all([
    api("/api/recovery-codes"),
    api("/api/audit-logs"),
  ]);

  $("stat-active").textContent = codesData.summary.active;
  $("stat-used").textContent = codesData.summary.used;
  $("stat-revoked").textContent = codesData.summary.revoked;
  $("stat-entropy").textContent = `${codesData.entropy_bits} bit`;

  const tbody = $("codes-tbody");
  if (!codesData.items.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">Chưa có bộ mã khôi phục nào. Hãy bấm "Khởi tạo bộ mã".</td></tr>`;
  } else {
    tbody.innerHTML = codesData.items
      .map(
        (item) => `
      <tr>
        <td>#${item.id}</td>
        <td><code>${item.batch_id}</code></td>
        <td><code>${item.salt_preview}</code></td>
        <td><code>${item.hash_preview}</code></td>
        <td>${statusBadge(item.status)}</td>
        <td>${formatDate(item.expires_at)}</td>
        <td>${formatDate(item.used_at || item.revoked_at)}</td>
      </tr>`
      )
      .join("");
  }

  const logsBody = $("logs-tbody");
  if (!logsData.logs.length) {
    logsBody.innerHTML = `<tr><td colspan="4" class="empty">Chưa có nhật ký.</td></tr>`;
  } else {
    logsBody.innerHTML = logsData.logs
      .map(
        (log) => `
      <tr>
        <td>${formatDate(log.created_at)}</td>
        <td><code>${log.event_type}</code></td>
        <td>${log.ip_address}</td>
        <td>${log.details}</td>
      </tr>`
      )
      .join("");
  }
}

async function checkAuth() {
  try {
    const data = await api("/api/auth/me");
    currentUsername = data.user.username;
    $("current-user-label").textContent = `👤 ${data.user.username} (${data.user.email})`;
    $("user-bar").classList.remove("hidden");
    $("auth-section").classList.add("hidden");
    $("dashboard-section").classList.remove("hidden");
    await refreshDashboard();
  } catch {
    currentUsername = "";
    $("user-bar").classList.add("hidden");
    $("auth-section").classList.remove("hidden");
    $("dashboard-section").classList.add("hidden");
  }
}

function showOneTimeCodes(codes) {
  lastGeneratedCodes = codes;
  $("onetime-codes-grid").innerHTML = codes
    .map((c) => `<div class="code-chip">${c}</div>`)
    .join("");
  $("onetime-box").classList.remove("hidden");
}

// --- Auth Forms ---
$("form-login").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: $("login-identifier").value,
        password: $("login-password").value,
      }),
    });
    $("login-password").value = "";
    showToast("Đăng nhập thành công!");
    await checkAuth();
  } catch (err) {
    showToast(err.message, true);
  }
});

$("form-register").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        username: $("reg-username").value,
        email: $("reg-email").value,
        password: $("reg-password").value,
      }),
    });
    $("reg-password").value = "";
    showToast("Đăng ký tài khoản thành công!");
    await checkAuth();
  } catch (err) {
    showToast(err.message, true);
  }
});

$("btn-logout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  lastGeneratedCodes = [];
  $("onetime-box").classList.add("hidden");
  showToast("Đã đăng xuất.");
  await checkAuth();
});

// --- Recovery Flow ---
$("form-recover-verify").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/recovery/verify", {
      method: "POST",
      body: JSON.stringify({
        identifier: $("rec-identifier").value,
        code: $("rec-code").value,
      }),
    });
    $("rec-code").value = "";
    $("form-recover-reset").classList.remove("hidden");
    showToast(`${res.message} (Còn lại ${res.remaining_active_codes} mã khả dụng)`);
  } catch (err) {
    const extra =
      typeof err.data?.attempts_remaining === "number"
        ? ` (Còn ${err.data.attempts_remaining} lần thử trước khi tạm khóa)`
        : "";
    showToast(`${err.message}${extra}`, true);
  }
});

$("form-recover-reset").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/recovery/reset-password", {
      method: "POST",
      body: JSON.stringify({ new_password: $("rec-new-password").value }),
    });
    $("rec-new-password").value = "";
    $("form-recover-reset").classList.add("hidden");
    showToast(res.message);
    await checkAuth();
  } catch (err) {
    showToast(err.message, true);
  }
});

// --- Generate / Regenerate / Revoke ---
$("btn-generate").addEventListener("click", async () => {
  try {
    const res = await api("/api/recovery-codes/generate", {
      method: "POST",
      body: JSON.stringify({ count: 8, ttl_days: 90 }),
    });
    showOneTimeCodes(res.codes);
    showToast(`Đã tạo bộ ${res.count} mã khôi phục (${res.entropy_bits} bit entropy). Hãy lưu ngay!`);
    await refreshDashboard();
  } catch (err) {
    showToast(err.message, true);
  }
});

function openReauthModal(action) {
  pendingReauthAction = action;
  $("reauth-password").value = "";
  if (action === "regenerate") {
    $("reauth-title").textContent = "Xác thực lại để Thu hồi & Tái tạo bộ mã";
    $("reauth-desc").textContent =
      "Toàn bộ mã khôi phục cũ sẽ bị thu hồi (vô hiệu hóa) ngay lập tức và thay bằng bộ 8 mã mới.";
    $("btn-confirm-reauth").textContent = "Thu hồi & Tái tạo";
  } else {
    $("reauth-title").textContent = "Xác thực lại để Thu hồi toàn bộ mã";
    $("reauth-desc").textContent =
      "Toàn bộ mã khôi phục đang hoạt động sẽ bị vô hiệu hóa và không thể sử dụng nữa.";
    $("btn-confirm-reauth").textContent = "Thu hồi ngay";
  }
  $("reauth-modal").classList.remove("hidden");
  $("reauth-password").focus();
}

$("btn-open-regen").addEventListener("click", () => openReauthModal("regenerate"));
$("btn-open-revoke").addEventListener("click", () => openReauthModal("revoke"));
$("btn-cancel-reauth").addEventListener("click", () => $("reauth-modal").classList.add("hidden"));

$("form-reauth").addEventListener("submit", async (e) => {
  e.preventDefault();
  const current_password = $("reauth-password").value;
  try {
    if (pendingReauthAction === "regenerate") {
      const res = await api("/api/recovery-codes/regenerate", {
        method: "POST",
        body: JSON.stringify({ current_password, count: 8, ttl_days: 90 }),
      });
      $("reauth-modal").classList.add("hidden");
      showOneTimeCodes(res.codes);
      showToast(
        `Đã thu hồi ${res.revoked_previous_count} mã cũ và tái tạo ${res.count} mã mới!`
      );
    } else {
      const res = await api("/api/recovery-codes/revoke", {
        method: "POST",
        body: JSON.stringify({ current_password }),
      });
      $("reauth-modal").classList.add("hidden");
      $("onetime-box").classList.add("hidden");
      lastGeneratedCodes = [];
      showToast(`Đã thu hồi ${res.revoked_count} mã khôi phục.`);
    }
    await refreshDashboard();
  } catch (err) {
    showToast(err.message, true);
  }
});

// --- One-time code helpers ---
$("btn-copy-codes").addEventListener("click", async () => {
  if (!lastGeneratedCodes.length) return;
  await navigator.clipboard.writeText(lastGeneratedCodes.join("\n"));
  showToast("Đã sao chép toàn bộ bộ mã vào Clipboard!");
});

$("btn-download-codes").addEventListener("click", () => {
  if (!lastGeneratedCodes.length) return;
  const content = [
    `MA KHOI PHUC TAI KHOAN MOT LAN (${currentUsername})`,
    `Thoi diem tao: ${new Date().toLocaleString("vi-VN")}`,
    `Luu y: Moi ma chi su dung duoc 1 lan duy nhat. Bao quan noi an toan!`,
    "--------------------------------------------------",
    ...lastGeneratedCodes,
  ].join("\n");
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `recovery-codes-${currentUsername || "account"}.txt`;
  a.click();
  URL.revokeObjectURL(url);
});

$("btn-dismiss-codes").addEventListener("click", () => {
  lastGeneratedCodes = [];
  $("onetime-codes-grid").innerHTML = "";
  $("onetime-box").classList.add("hidden");
});

$("btn-refresh").addEventListener("click", refreshDashboard);

checkAuth();
