import os
import re
import io
import base64
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, abort, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.exc import IntegrityError
from sqlalchemy import inspect, text
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY", "CHANGE-ME-IN-PRODUCTION"),
    SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///qaysha.db"),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "admin_login"
login_manager.login_message = "سجّلي الدخول للوصول إلى لوحة الإدارة."
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

# -------------------- Database Models --------------------

class Admin(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    role = db.Column(db.String(20), nullable=False, default="manager")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Shipment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tracking_number = db.Column(db.String(40), unique=True, nullable=False, index=True)
    customer_name = db.Column(db.String(120), nullable=False)
    status = db.Column(db.String(40), nullable=False, default="تم استلام الطلب")
    updated_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    events = db.relationship("ShipmentEvent", backref="shipment", cascade="all, delete-orphan",
                             order_by="ShipmentEvent.created_at.asc()")


class ShipmentEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    shipment_id = db.Column(db.Integer, db.ForeignKey("shipment.id"), nullable=False, index=True)
    status = db.Column(db.String(40), nullable=False)
    note = db.Column(db.String(250), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("admin.id"), nullable=False, index=True)
    shipment_id = db.Column(db.Integer, db.ForeignKey("shipment.id", ondelete="SET NULL"), nullable=True, index=True)
    title = db.Column(db.String(160), nullable=False)
    message = db.Column(db.String(300), nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class ShippingRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    service_type = db.Column(db.String(60), nullable=False)
    governorate = db.Column(db.String(60), nullable=False)
    notes = db.Column(db.String(1000), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    is_reviewed = db.Column(db.Boolean, default=False, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(Admin, int(user_id))


@app.context_processor
def inject_csrf():
    return {"csrf_token": generate_csrf}


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: https:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def json_error(message, code=400):
    return jsonify({"status": "error", "message": message}), code


def clean_text(value, max_length, required=True):
    if value is None:
        value = ""
    value = str(value).strip()
    if required and not value:
        raise ValueError("يرجى استكمال جميع الحقول المطلوبة.")
    if len(value) > max_length:
        raise ValueError("أحد الحقول أطول من المسموح.")
    return value


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if getattr(current_user, "role", "manager") not in roles:
                if request.path.startswith("/api/"):
                    return json_error("ليست لديك صلاحية لتنفيذ هذا الإجراء.", 403)
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator

def notify_shipment_status(shipment, old_status):
    if old_status == shipment.status:
        return
    users = Admin.query.filter_by(is_active=True).all()
    for user in users:
        db.session.add(Notification(
            user_id=user.id, shipment_id=shipment.id,
            title="تم تحديث حالة شحنة",
            message=f"الشحنة {shipment.tracking_number}: {old_status} ← {shipment.status}"
        ))

def admin_required_json(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapper


# -------------------- Public Pages --------------------

@app.get("/")
def index():
    return render_template("index.html")


@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def admin_login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        admin = Admin.query.filter_by(username=username, is_active=True).first()
        if admin and admin.check_password(password):
            login_user(admin)
            return redirect(url_for("index"))
        flash("اسم المستخدم أو كلمة المرور غير صحيحة.", "error")
    return render_template("login.html")


@app.post("/admin/logout")
@login_required
def admin_logout():
    logout_user()
    return redirect(url_for("index"))


# -------------------- Tracking API --------------------

@app.get("/api/track")
@limiter.limit("20 per minute")
def track_shipment():
    number = request.args.get("number", "").strip()
    if not number or len(number) > 40:
        return json_error("أدخل رقم شحنة صحيحًا.")
    shipment = Shipment.query.filter_by(tracking_number=number).first()
    if not shipment:
        return jsonify({"status": "not_found", "message": "لم نعثر على شحنة بهذا الرقم."}), 404
    return jsonify({
        "status": "found",
        "tracking_number": shipment.tracking_number,
        "customer": shipment.customer_name,
        "details": shipment.status,
        "updated_at": shipment.updated_at.strftime("%Y-%m-%d %H:%M"),
        "events": [{
            "status": event.status,
            "note": event.note,
            "created_at": event.created_at.strftime("%Y-%m-%d %H:%M")
        } for event in shipment.events]
    })


# -------------------- Shipments CRUD (Admin only) --------------------

@app.get("/api/shipments")
@role_required("manager", "employee")
def get_shipments():
    shipments = Shipment.query.order_by(Shipment.id.desc()).all()
    return jsonify([{
        "id": s.id,
        "tracking_number": s.tracking_number,
        "customer_name": s.customer_name,
        "status": s.status,
        "updated_at": s.updated_at.strftime("%Y-%m-%d %H:%M")
    } for s in shipments])


@app.post("/api/shipments")
@role_required("manager")
def create_shipment():
    data = request.get_json(silent=True) or {}
    try:
        tracking = clean_text(data.get("tracking_number"), 40)
        customer = clean_text(data.get("customer_name"), 120)
        status = clean_text(data.get("status"), 40)
        note = clean_text(data.get("note", ""), 250, required=False)
    except ValueError as exc:
        return json_error(str(exc))
    if Shipment.query.filter_by(tracking_number=tracking).first():
        return json_error("رقم الشحنة مستخدم بالفعل.", 409)
    shipment = Shipment(tracking_number=tracking, customer_name=customer, status=status)
    shipment.events.append(ShipmentEvent(status=status, note=note or "تم إنشاء الشحنة"))
    db.session.add(shipment)
    db.session.flush()
    notify_shipment_status(shipment, "غير مسجل")
    db.session.commit()
    return jsonify({"status": "success", "message": "تمت إضافة الشحنة بنجاح.", "id": shipment.id}), 201


@app.route("/api/shipments/<int:shipment_id>", methods=["PUT", "PATCH"])
@role_required("manager", "employee")
def update_shipment(shipment_id):
    shipment = db.get_or_404(Shipment, shipment_id)
    data = request.get_json(silent=True) or {}
    old_status = shipment.status
    if current_user.role == "employee" and set(data) - {"status", "note"}:
        return json_error("الموظف مسموح له بتحديث الحالة والملاحظة فقط.", 403)
    try:
        if "tracking_number" in data:
            tracking = clean_text(data["tracking_number"], 40)
            duplicate = Shipment.query.filter(
                Shipment.tracking_number == tracking, Shipment.id != shipment.id
            ).first()
            if duplicate:
                return json_error("رقم الشحنة الجديد مستخدم بالفعل.", 409)
            shipment.tracking_number = tracking
        if "customer_name" in data:
            shipment.customer_name = clean_text(data["customer_name"], 120)
        if "status" in data:
            new_status = clean_text(data["status"], 40)
            if new_status != shipment.status:
                shipment.status = new_status
                note = clean_text(data.get("note", ""), 250, required=False)
                shipment.events.append(ShipmentEvent(status=new_status, note=note))
        shipment.updated_at = datetime.now(timezone.utc)
    except ValueError as exc:
        return json_error(str(exc))
    notify_shipment_status(shipment, old_status)
    db.session.commit()
    return jsonify({"status": "success", "message": "تم تحديث بيانات الشحنة."})


@app.delete("/api/shipments/<int:shipment_id>")
@role_required("manager")
def delete_shipment(shipment_id):
    shipment = db.get_or_404(Shipment, shipment_id)
    db.session.delete(shipment)
    db.session.commit()
    return jsonify({"status": "success", "message": "تم حذف الشحنة."})


# -------------------- Shipping Requests --------------------

@app.post("/api/request-shipping")
@limiter.limit("5 per minute")
def create_shipping_request():
    data = request.get_json(silent=True) or {}
    try:
        name = clean_text(data.get("name"), 120)
        phone = clean_text(data.get("phone"), 20)
        service_type = clean_text(data.get("service_type"), 60)
        governorate = clean_text(data.get("governorate"), 60)
        notes = clean_text(data.get("notes", ""), 1000, required=False)
    except ValueError as exc:
        return json_error(str(exc))
    if not re.fullmatch(r"[0-9+()\\-\\s]{8,20}", phone):
        return json_error("رقم الهاتف غير صحيح.")
    allowed_services = {"شحن وتوصيل", "تخزين", "توزيع", "شحن وتخزين وتوزيع"}
    if service_type not in allowed_services:
        return json_error("نوع الخدمة غير صحيح.")
    req_item = ShippingRequest(name=name, phone=phone, service_type=service_type,
                               governorate=governorate, notes=notes)
    db.session.add(req_item)
    db.session.commit()
    return jsonify({"status": "success", "message": "تم استلام طلبك، وسنتواصل معك قريبًا."}), 201


@app.get("/api/shipping-requests")
@role_required("manager", "employee")
def get_shipping_requests():
    items = ShippingRequest.query.order_by(ShippingRequest.created_at.desc()).all()
    return jsonify([{
        "id": item.id, "name": item.name, "phone": item.phone,
        "service_type": item.service_type, "governorate": item.governorate,
        "notes": item.notes, "created_at": item.created_at.strftime("%Y-%m-%d %H:%M"),
        "is_reviewed": item.is_reviewed
    } for item in items])


@app.route("/api/shipping-requests/<int:req_id>", methods=["PUT", "PATCH"])
@role_required("manager", "employee")
def update_shipping_request(req_id):
    item = db.get_or_404(ShippingRequest, req_id)
    data = request.get_json(silent=True) or {}
    if current_user.role == "employee" and set(data) - {"is_reviewed"}:
        return json_error("الموظف مسموح له بتحديث حالة مراجعة الطلب فقط.", 403)
    try:
        for field, limit in {"name": 120, "phone": 20, "service_type": 60,
                             "governorate": 60, "notes": 1000}.items():
            if field in data:
                setattr(item, field, clean_text(data[field], limit, required=(field != "notes")))
        if "is_reviewed" in data:
            item.is_reviewed = bool(data["is_reviewed"])
    except ValueError as exc:
        return json_error(str(exc))
    db.session.commit()
    return jsonify({"status": "success", "message": "تم تحديث الطلب."})


@app.delete("/api/shipping-requests/<int:req_id>")
@role_required("manager")
def delete_shipping_request(req_id):
    item = db.get_or_404(ShippingRequest, req_id)
    db.session.delete(item)
    db.session.commit()
    return jsonify({"status": "success", "message": "تم حذف الطلب."})


@app.get("/api/dashboard")
@login_required
def dashboard_stats():
    return jsonify({
        "shipments": Shipment.query.count(),
        "requests": ShippingRequest.query.count(),
        "delivered": Shipment.query.filter_by(status="تم التسليم").count(),
        "in_transit": Shipment.query.filter_by(status="جارِ التوصيل").count()
    })


@app.post("/api/shipping-requests/<int:req_id>/create-shipment")
@role_required("manager")
def create_shipment_from_request(req_id):
    """Convert an incoming customer request into a shipment."""
    req_item = db.get_or_404(ShippingRequest, req_id)
    data = request.get_json(silent=True) or {}
    try:
        tracking = clean_text(data.get("tracking_number"), 40)
        status = clean_text(data.get("status", "تم استلام الطلب"), 40)
    except ValueError as exc:
        return json_error(str(exc))
    if Shipment.query.filter_by(tracking_number=tracking).first():
        return json_error("رقم الشحنة مستخدم بالفعل.", 409)

    shipment = Shipment(
        tracking_number=tracking,
        customer_name=req_item.name,
        status=status
    )
    shipment.events.append(ShipmentEvent(
        status=status,
        note=f"تم إنشاء الشحنة من طلب العميل رقم {req_item.id}"
    ))
    db.session.add(shipment)
    db.session.flush()
    notify_shipment_status(shipment, "غير مسجل")
    req_item.is_reviewed = True
    db.session.commit()
    return jsonify({
        "status": "success",
        "message": "تم تحويل طلب العميل إلى شحنة بنجاح.",
        "shipment_id": shipment.id,
        "tracking_number": shipment.tracking_number
    }), 201


@app.get("/api/reports/daily")
@login_required
def daily_report():
    """Return shipment and request counts for the last seven calendar days."""
    from datetime import timedelta
    today = datetime.now(timezone.utc).date()
    days = []
    for offset in range(6, -1, -1):
        day = today - timedelta(days=offset)
        start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
        end = start + timedelta(days=1)
        days.append({
            "date": day.strftime("%Y-%m-%d"),
            "label": day.strftime("%d/%m"),
            "shipments": Shipment.query.filter(
                Shipment.updated_at >= start, Shipment.updated_at < end
            ).count(),
            "requests": ShippingRequest.query.filter(
                ShippingRequest.created_at >= start, ShippingRequest.created_at < end
            ).count()
        })
    return jsonify({
        "period": "آخر 7 أيام",
        "totals": {
            "shipments": sum(d["shipments"] for d in days),
            "requests": sum(d["requests"] for d in days)
        },
        "days": days
    })


@app.get("/api/notifications")
@role_required("manager", "employee")
def get_notifications():
    items = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).limit(30).all()
    return jsonify({"unread": sum(not item.is_read for item in items), "items": [{
        "id": item.id, "title": item.title, "message": item.message,
        "is_read": item.is_read, "created_at": item.created_at.strftime("%Y-%m-%d %H:%M")
    } for item in items]})

@app.post("/api/notifications/<int:notification_id>/read")
@role_required("manager", "employee")
def mark_notification_read(notification_id):
    item = db.get_or_404(Notification, notification_id)
    if item.user_id != current_user.id:
        return json_error("غير مصرح.", 403)
    item.is_read = True
    db.session.commit()
    return jsonify({"status": "success"})

@app.get("/shipment/<int:shipment_id>/label")
@role_required("manager", "employee")
def shipment_label(shipment_id):
    import qrcode
    shipment = db.get_or_404(Shipment, shipment_id)
    tracking_url = url_for("index", _external=True, tracking=shipment.tracking_number)
    qr = qrcode.make(tracking_url)
    buffer = io.BytesIO(); qr.save(buffer, format="PNG")
    qr_data = base64.b64encode(buffer.getvalue()).decode("ascii")
    return render_template("label.html", shipment=shipment, qr_data=qr_data)

@app.get("/api/export/shipments.xlsx")
@role_required("manager", "employee")
def export_shipments_excel():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    wb = Workbook(); ws = wb.active; ws.title = "Shipments"; ws.sheet_view.rightToLeft = True
    ws.append(["رقم التتبع", "اسم العميل", "الحالة", "آخر تحديث"])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF"); cell.fill = PatternFill("solid", fgColor="243D32")
        cell.alignment = Alignment(horizontal="right")
    for item in Shipment.query.order_by(Shipment.id.desc()).all():
        ws.append([item.tracking_number, item.customer_name, item.status, item.updated_at.strftime("%Y-%m-%d %H:%M")])
    for column, width in {"A":22,"B":28,"C":24,"D":22}.items(): ws.column_dimensions[column].width = width
    req_ws = wb.create_sheet("طلبات الشحن"); req_ws.sheet_view.rightToLeft = True
    req_ws.append(["الاسم", "الهاتف", "الخدمة", "المحافظة", "التاريخ", "تمت المراجعة"])
    for cell in req_ws[1]:
        cell.font = Font(bold=True, color="FFFFFF"); cell.fill = PatternFill("solid", fgColor="243D32")
        cell.alignment = Alignment(horizontal="right")
    for item in ShippingRequest.query.order_by(ShippingRequest.id.desc()).all():
        req_ws.append([item.name, item.phone, item.service_type, item.governorate, item.created_at.strftime("%Y-%m-%d %H:%M"), "نعم" if item.is_reviewed else "لا"])
    for column, width in {"A":25,"B":18,"C":25,"D":18,"E":22,"F":18}.items(): req_ws.column_dimensions[column].width = width
    output = io.BytesIO(); wb.save(output); output.seek(0)
    return send_file(output, as_attachment=True, download_name="qaysha_shipments.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

@app.get("/api/export/shipments.pdf")
@role_required("manager", "employee")
def export_shipments_pdf():
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    import arabic_reshaper
    from bidi.algorithm import get_display
    font_path = os.path.join(app.root_path, "static", "fonts", "DejaVuSans.ttf")
    pdfmetrics.registerFont(TTFont("QayshaArabic", font_path))
    def ar(value): return get_display(arabic_reshaper.reshape(str(value)))
    output = io.BytesIO(); doc = SimpleDocTemplate(output, pagesize=landscape(A4), rightMargin=24, leftMargin=24, topMargin=24, bottomMargin=24)
    styles = getSampleStyleSheet(); title = ParagraphStyle("ArabicTitle", parent=styles["Title"], fontName="QayshaArabic", alignment=2)
    cell = ParagraphStyle("ArabicCell", parent=styles["Normal"], fontName="QayshaArabic", fontSize=8, alignment=2)
    rows = [[Paragraph(ar(x), cell) for x in ["رقم التتبع", "اسم العميل", "الحالة", "آخر تحديث"]]]
    for item in Shipment.query.order_by(Shipment.id.desc()).all():
        rows.append([Paragraph(ar(x), cell) for x in [item.tracking_number, item.customer_name, item.status, item.updated_at.strftime("%Y-%m-%d %H:%M")] ])
    table = Table(rows, repeatRows=1, colWidths=[150,190,170,150]); table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#243d32")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.HexColor("#dce5dc")),("VALIGN",(0,0),(-1,-1),"MIDDLE"),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#f4f7f3")]),("LEFTPADDING",(0,0),(-1,-1),7),("RIGHTPADDING",(0,0),(-1,-1),7)]))
    request_rows = [[Paragraph(ar(x), cell) for x in ["اسم العميل", "الهاتف", "الخدمة", "المحافظة", "تاريخ الطلب"]]]
    for item in ShippingRequest.query.order_by(ShippingRequest.id.desc()).all():
        request_rows.append([Paragraph(ar(x), cell) for x in [item.name, item.phone, item.service_type, item.governorate, item.created_at.strftime("%Y-%m-%d %H:%M")] ])
    request_table = Table(request_rows, repeatRows=1, colWidths=[170,120,170,130,150]); request_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#49664e")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.HexColor("#dce5dc")),("VALIGN",(0,0),(-1,-1),"MIDDLE"),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#f4f7f3")])]))
    doc.build([Paragraph(ar("قيسها | تقرير الشحنات"), title), Spacer(1,14), table, Spacer(1,22), Paragraph(ar("طلبات الشحن"), title), Spacer(1,12), request_table]); output.seek(0)
    return send_file(output, as_attachment=True, download_name="qaysha_shipments.pdf", mimetype="application/pdf")

@app.get("/admin/users")
@role_required("manager")
def manage_users_page():
    return render_template("users.html", users=Admin.query.order_by(Admin.id).all())

@app.post("/admin/users")
@role_required("manager")
def create_employee():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "employee")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,80}", username) or len(password) < 12 or role not in {"manager", "employee"}:
        flash("تحققي من اسم المستخدم وكلمة المرور (12 حرفًا على الأقل) والصلاحية.", "error")
        return redirect(url_for("manage_users_page"))
    if Admin.query.filter_by(username=username).first():
        flash("اسم المستخدم موجود بالفعل.", "error"); return redirect(url_for("manage_users_page"))
    user = Admin(username=username, role=role); user.set_password(password); db.session.add(user); db.session.commit()
    flash("تم إنشاء الحساب.", "success"); return redirect(url_for("manage_users_page"))

@app.post("/admin/users/<int:user_id>/toggle")
@role_required("manager")
def toggle_user(user_id):
    user = db.get_or_404(Admin, user_id)
    if user.id == current_user.id:
        flash("لا يمكنك إيقاف حسابك الحالي.", "error")
    else:
        user.is_active = not user.is_active; db.session.commit(); flash("تم تحديث حالة الحساب.", "success")
    return redirect(url_for("manage_users_page"))

@app.cli.command("create-admin")
def create_admin():
    """Create an admin: flask --app app create-admin"""
    import getpass
    username = input("Admin username: ").strip()
    password = getpass.getpass("Admin password (12+ chars): ")
    if len(password) < 12:
        raise SystemExit("Password must be at least 12 characters.")
    if Admin.query.filter_by(username=username).first():
        raise SystemExit("Username already exists.")
    role = input("Role (manager/employee) [manager]: ").strip().lower() or "manager"
    if role not in {"manager", "employee"}:
        raise SystemExit("Role must be manager or employee.")
    admin = Admin(username=username, role=role)
    admin.set_password(password)
    db.session.add(admin)
    db.session.commit()
    print("Admin created.")


@app.cli.command("init-db")
def init_db():
    db.create_all()
    columns = {column["name"] for column in inspect(db.engine).get_columns("admin")}
    if "role" not in columns:
        db.session.execute(text("ALTER TABLE admin ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'manager'"))
        db.session.commit()
    print("Database initialized / migrated.")


@app.errorhandler(413)
def too_large(_error):
    return json_error("حجم البيانات المرسلة أكبر من المسموح.", 413)


@app.errorhandler(429)
def rate_limited(_error):
    return json_error("تم تجاوز عدد المحاولات المسموح. حاول لاحقًا.", 429)


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
