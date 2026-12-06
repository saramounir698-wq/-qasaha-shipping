const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

async function api(url, options = {}) {
  const headers = { ...(options.headers || {}), "X-CSRFToken": csrfToken };
  if (options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const response = await fetch(url, { ...options, headers, credentials: "same-origin" });
  let data = {};
  try { data = await response.json(); } catch (_) { data = { message: "تعذر قراءة استجابة الخادم." }; }
  if (!response.ok) throw new Error(data.message || "حدث خطأ غير متوقع.");
  return data;
}
function showResult(element, message, success = true) {
  if (!element) return;
  element.className = `form-result ${success ? "message-success" : "message-error"}`;
  element.textContent = message;
}
const menuToggle = document.getElementById("menuToggle");
menuToggle?.addEventListener("click", () => document.getElementById("mainNav")?.classList.toggle("open"));
document.querySelectorAll("#mainNav a").forEach(a => a.addEventListener("click", () => document.getElementById("mainNav")?.classList.remove("open")));
document.getElementById("printLabel")?.addEventListener("click", () => window.print());

const observer = new IntersectionObserver(entries => entries.forEach(entry => {
  if (entry.isIntersecting) { entry.target.classList.add("visible"); observer.unobserve(entry.target); }
}), { threshold: 0.12 });
document.querySelectorAll(".reveal").forEach(el => observer.observe(el));

document.getElementById("trackForm")?.addEventListener("submit", async e => {
  e.preventDefault();
  const number = document.getElementById("trackInput").value.trim();
  const result = document.getElementById("trackResult");
  result.textContent = "جارِ البحث عن الشحنة...";
  try {
    const data = await api(`/api/track?number=${encodeURIComponent(number)}`);
    const events = (data.events || []).map(ev => `<li><b>${escapeHtml(ev.status)}</b><small>${escapeHtml(ev.created_at)} — ${escapeHtml(ev.note)}</small></li>`).join("");
    result.innerHTML = `<div class="track-status"><b>${escapeHtml(data.customer)}</b> — ${escapeHtml(data.details)}<br><small>آخر تحديث: ${escapeHtml(data.updated_at)}</small></div>${events ? `<ol class="timeline">${events}</ol>` : ""}`;
  } catch (err) { result.textContent = err.message; result.className = "track-result message-error"; }
});

const trackingFromLink = new URLSearchParams(window.location.search).get("tracking");
if (trackingFromLink && document.getElementById("trackInput")) {
  document.getElementById("trackInput").value = trackingFromLink;
  document.getElementById("trackForm")?.requestSubmit();
}

document.getElementById("shippingForm")?.addEventListener("submit", async e => {
  e.preventDefault();
  const form = e.currentTarget;
  const result = document.getElementById("formResult");
  const payload = Object.fromEntries(["name","phone","service_type","governorate","notes"].map(id => [id, document.getElementById(id).value.trim()]));
  try {
    const data = await api("/api/request-shipping", { method: "POST", body: JSON.stringify(payload) });
    showResult(result, data.message, true); form.reset();
  } catch (err) { showResult(result, err.message, false); }
});

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[ch]));
}


function renderDailyChart(days) {
  const chart = document.getElementById("dailyChart");
  if (!chart) return;
  const maxValue = Math.max(1, ...days.flatMap(d => [d.shipments, d.requests]));
  chart.innerHTML = days.map(day => {
    const shipmentHeight = Math.max(day.shipments ? 8 : 2, day.shipments / maxValue * 100);
    const requestHeight = Math.max(day.requests ? 8 : 2, day.requests / maxValue * 100);
    return `<div class="chart-day">
      <div class="chart-bars">
        <span class="chart-bar shipment-bar" style="height:${shipmentHeight}%" title="الشحنات: ${day.shipments}"><b>${day.shipments}</b></span>
        <span class="chart-bar request-bar" style="height:${requestHeight}%" title="الطلبات: ${day.requests}"><b>${day.requests}</b></span>
      </div><small>${escapeHtml(day.label)}</small></div>`;
  }).join("");
}

const shipmentForm = document.getElementById("shipmentForm");
if (shipmentForm) {
  const body = document.getElementById("shipmentsBody");
  const message = document.getElementById("adminMessage");
  const resetForm = () => {
    shipmentForm.reset(); document.getElementById("shipmentId").value = "";
    document.getElementById("shipmentSubmit").textContent = "إضافة الشحنة";
    document.getElementById("cancelEdit").hidden = true;
  };
  async function loadAdmin() {
    try {
      const [shipments, requests, stats, report] = await Promise.all([
        api("/api/shipments"), api("/api/shipping-requests"),
        api("/api/dashboard"), api("/api/reports/daily")
      ]);
      body.innerHTML = shipments.length ? shipments.map(s => `<tr>
        <td>${escapeHtml(s.tracking_number)}</td><td>${escapeHtml(s.customer_name)}</td>
        <td>${escapeHtml(s.status)}</td><td>${escapeHtml(s.updated_at)}</td>
        <td><a class="table-btn" href="/shipment/${s.id}/label" target="_blank" rel="noopener">طباعة البوليصة</a><button class="table-btn" data-edit="${s.id}">تعديل</button>${document.body.dataset.role === "manager" ? `<button class="table-btn delete" data-delete="${s.id}">حذف</button>` : ""}</td></tr>`).join("") :
        '<tr><td colspan="5">لا توجد شحنات مسجلة.</td></tr>';
      document.getElementById("requestsBody").innerHTML = requests.length ? requests.map(r => `<tr>
        <td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.phone)}</td><td>${escapeHtml(r.service_type)}</td>
        <td>${escapeHtml(r.governorate)}</td><td>${escapeHtml(r.created_at)}</td>
        <td><button class="table-btn convert" data-convert="${r.id}">إنشاء شحنة</button>
        <button class="table-btn" data-reviewed="${r.id}" data-value="${!r.is_reviewed}">${r.is_reviewed ? "إلغاء المراجعة" : "تمت المراجعة"}</button>
        <button class="table-btn delete" data-request-delete="${r.id}">حذف</button></td></tr>`).join("") :
        '<tr><td colspan="6">لا توجد طلبات واردة.</td></tr>';
      document.getElementById("statShipments").textContent = stats.shipments;
      document.getElementById("statRequests").textContent = stats.requests;
      document.getElementById("statDelivered").textContent = stats.delivered;
      document.getElementById("statTransit").textContent = stats.in_transit;
      document.getElementById("reportShipments").textContent = report.totals.shipments;
      document.getElementById("reportRequests").textContent = report.totals.requests;
      renderDailyChart(report.days);
      const notificationData = await api("/api/notifications");
      const notificationList = document.getElementById("notificationsList");
      if (notificationList) notificationList.innerHTML = notificationData.items.length ? notificationData.items.map(n => `<div class="notification-item ${n.is_read ? "read" : "unread"}"><b>${escapeHtml(n.title)}</b><p>${escapeHtml(n.message)}</p><small>${escapeHtml(n.created_at)}</small>${n.is_read ? "" : `<button class="table-btn" data-notification-read="${n.id}">تمت القراءة</button>`}</div>`).join("") : "لا توجد إشعارات حتى الآن.";
    } catch (err) { showResult(message, err.message, false); }
  }
  shipmentForm.addEventListener("submit", async e => {
    e.preventDefault();
    const id = document.getElementById("shipmentId").value;
    const payload = document.body.dataset.role === "employee" ? {
      status: document.getElementById("shipmentStatus").value,
      note: document.getElementById("shipmentNote").value.trim()
    } : {
      tracking_number: document.getElementById("trackingNumber").value.trim(),
      customer_name: document.getElementById("customerName").value.trim(),
      status: document.getElementById("shipmentStatus").value,
      note: document.getElementById("shipmentNote").value.trim()
    };
    if (document.body.dataset.role === "employee" && !id) { showResult(message, "اختاري شحنة من الجدول أولًا.", false); return; }
    try {
      const data = await api(id ? `/api/shipments/${id}` : "/api/shipments", {
        method: id ? "PUT" : "POST", body: JSON.stringify(payload)
      });
      showResult(message, data.message); resetForm(); loadAdmin();
    } catch (err) { showResult(message, err.message, false); }
  });
  document.getElementById("cancelEdit").addEventListener("click", resetForm);
  body.addEventListener("click", async e => {
    const editId = e.target.dataset.edit, deleteId = e.target.dataset.delete;
    try {
      if (editId) {
        const all = await api("/api/shipments");
        const s = all.find(x => x.id === Number(editId)); if (!s) return;
        document.getElementById("shipmentId").value = s.id;
        document.getElementById("trackingNumber").value = s.tracking_number;
        document.getElementById("customerName").value = s.customer_name;
        document.getElementById("shipmentStatus").value = s.status;
        document.getElementById("shipmentSubmit").textContent = "حفظ التعديلات";
        document.getElementById("cancelEdit").hidden = false;
        shipmentForm.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      if (deleteId && confirm("هل أنت متأكد من حذف الشحنة؟")) {
        const data = await api(`/api/shipments/${deleteId}`, { method: "DELETE" });
        showResult(message, data.message); loadAdmin();
      }
    } catch (err) { showResult(message, err.message, false); }
  });
  document.getElementById("requestsBody").addEventListener("click", async e => {
    try {
      if (e.target.dataset.convert) {
        const id = e.target.dataset.convert;
        const tracking = prompt("أدخلي رقم تتبع جديد للشحنة:");
        if (!tracking || !tracking.trim()) return;
        const data = await api(`/api/shipping-requests/${id}/create-shipment`, {
          method: "POST",
          body: JSON.stringify({ tracking_number: tracking.trim(), status: "تم استلام الطلب" })
        });
        showResult(message, `${data.message} رقم التتبع: ${data.tracking_number}`);
        loadAdmin();
      }
      if (e.target.dataset.reviewed) {
        const id = e.target.dataset.reviewed;
        await api(`/api/shipping-requests/${id}`, { method: "PATCH", body: JSON.stringify({ is_reviewed: e.target.dataset.value === "true" }) });
        loadAdmin();
      }
      if (e.target.dataset.requestDelete && confirm("هل تريد حذف طلب العميل؟")) {
        await api(`/api/shipping-requests/${e.target.dataset.requestDelete}`, { method: "DELETE" }); loadAdmin();
      }
    } catch (err) { showResult(message, err.message, false); }
  });
  document.getElementById("notificationsList")?.addEventListener("click", async e => {
    const id = e.target.dataset.notificationRead; if (!id) return;
    try { await api(`/api/notifications/${id}/read`, { method: "POST" }); loadAdmin(); }
    catch (err) { showResult(message, err.message, false); }
  });
  loadAdmin();
}
