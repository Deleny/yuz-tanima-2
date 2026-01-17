"""
Yoklama Sistemi - Flask Web Uygulaması
Python MVC: Flask + Jinja2 + SQLite (Lokal)
Kayıt sistemi ve gelişmiş admin paneli
"""
import os
import io
import csv
import sqlite3
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    Response,
    g,
)
import bcrypt

import face_utils

# ==================== CONFIG ====================
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "yoklama-gizli-anahtar-2026")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "yoklama.db"


def _safe_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


SESSION_TTL_MINUTES = max(30, _safe_int(os.getenv("SESSION_TTL_MINUTES"), 120))


# ==================== DATABASE ====================

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(str(DATABASE))
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False, commit=False):
    query = query.replace("%s", "?").replace("NOW()", "datetime('now')")
    db = get_db()
    cursor = db.execute(query, args)
    if commit:
        db.commit()
        return cursor.lastrowid
    rv = cursor.fetchall()
    return (dict(rv[0]) if rv else None) if one else [dict(row) for row in rv]


def init_db():
    """Veritabanını başlat."""
    db = get_db()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS kullanicilar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            sifre_hash TEXT NOT NULL,
            ad_soyad TEXT NOT NULL,
            rol TEXT DEFAULT 'ogrenci',
            onaylandi INTEGER DEFAULT 0,
            yuz_encoding BLOB,
            numara TEXT,
            sinif INTEGER,
            olusturma_tarihi TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS dersler (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ad TEXT NOT NULL,
            kod TEXT UNIQUE NOT NULL,
            ogretmen_id INTEGER,
            FOREIGN KEY (ogretmen_id) REFERENCES kullanicilar(id)
        );

        CREATE TABLE IF NOT EXISTS kayitlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ogrenci_id INTEGER NOT NULL,
            ders_id INTEGER NOT NULL,
            kayit_tarihi TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (ogrenci_id) REFERENCES kullanicilar(id),
            FOREIGN KEY (ders_id) REFERENCES dersler(id),
            UNIQUE(ogrenci_id, ders_id)
        );

        CREATE TABLE IF NOT EXISTS yoklama_oturumlari (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ders_id INTEGER NOT NULL,
            baslangic_tarihi TEXT DEFAULT (datetime('now')),
            bitis_tarihi TEXT,
            aktif INTEGER DEFAULT 1,
            FOREIGN KEY (ders_id) REFERENCES dersler(id)
        );

        CREATE TABLE IF NOT EXISTS yoklamalar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            oturum_id INTEGER NOT NULL,
            ogrenci_id INTEGER NOT NULL,
            katilim_tarihi TEXT DEFAULT (datetime('now')),
            yuz_dogrulandi INTEGER DEFAULT 0,
            FOREIGN KEY (oturum_id) REFERENCES yoklama_oturumlari(id),
            FOREIGN KEY (ogrenci_id) REFERENCES kullanicilar(id)
        );

        DELETE FROM yoklamalar
        WHERE id NOT IN (
            SELECT MIN(id) FROM yoklamalar GROUP BY oturum_id, ogrenci_id
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_yoklamalar_unique
            ON yoklamalar(oturum_id, ogrenci_id);

        CREATE INDEX IF NOT EXISTS idx_yoklamalar_ogrenci
            ON yoklamalar(ogrenci_id);

        CREATE INDEX IF NOT EXISTS idx_kayitlar_ders
            ON kayitlar(ders_id);

        CREATE INDEX IF NOT EXISTS idx_kayitlar_ogrenci
            ON kayitlar(ogrenci_id);

        CREATE INDEX IF NOT EXISTS idx_dersler_ogretmen
            ON dersler(ogretmen_id);

        CREATE INDEX IF NOT EXISTS idx_kullanicilar_rol
            ON kullanicilar(rol, onaylandi);

        CREATE INDEX IF NOT EXISTS idx_yoklama_oturumlari_ders
            ON yoklama_oturumlari(ders_id);
    """)

    sifre_admin = bcrypt.hashpw("admin123".encode(), bcrypt.gensalt()).decode()
    try:
        db.execute(
            "INSERT INTO kullanicilar (email, sifre_hash, ad_soyad, rol, onaylandi)"
            " VALUES (?, ?, ?, ?, ?)",
            ("admin@yoklama.com", sifre_admin, "Admin", "admin", 1),
        )
    except sqlite3.IntegrityError:
        pass

    db.commit()
    print("SQLite veritabanı hazır")


def close_expired_sessions():
    """Belirli bir süreden eski aktif oturumları kapat."""
    db = get_db()
    db.execute(
        """
        UPDATE yoklama_oturumlari
        SET aktif = 0, bitis_tarihi = datetime('now')
        WHERE aktif = 1
          AND baslangic_tarihi <= datetime('now', ?)
        """,
        (f"-{SESSION_TTL_MINUTES} minutes",),
    )
    db.commit()


# ==================== AUTH HELPERS ====================

def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def check_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Lütfen giriş yapın", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get("rol") not in roles:
                flash("Bu sayfaya erişim yetkiniz yok", "danger")
                return redirect(url_for("login"))
            return f(*args, **kwargs)

        return decorated

    return decorator


# ==================== ROUTES: AUTH ====================

@app.route("/")
def index():
    if "user_id" in session:
        rol = session.get("rol")
        if rol == "admin":
            return redirect(url_for("admin_dashboard"))
        if rol == "ogretmen":
            return redirect(url_for("ogretmen_dashboard"))
        return redirect(url_for("ogrenci_dashboard"))
    return redirect(url_for("login"))


@app.route("/giris", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        sifre = request.form.get("sifre", "")

        if not email or not sifre:
            flash("Email ve şifre gerekli", "danger")
            return render_template("login.html")

        user = query_db(
            "SELECT * FROM kullanicilar WHERE lower(email) = ?",
            (email,),
            one=True,
        )

        if not user:
            flash("Email veya şifre hatalı", "danger")
            return render_template("login.html")

        if not user.get("onaylandi"):
            flash("Hesabınız henüz onaylanmadı", "warning")
            return render_template("login.html")

        if not check_password(sifre, user["sifre_hash"]):
            flash("Email veya şifre hatalı", "danger")
            return render_template("login.html")

        session["user_id"] = user["id"]
        session["email"] = user["email"]
        session["ad_soyad"] = user["ad_soyad"]
        session["rol"] = user["rol"]
        session["yuz_var"] = user["yuz_encoding"] is not None

        flash(f"Hoş geldin {user['ad_soyad']}!", "success")

        if user["rol"] == "admin":
            return redirect(url_for("admin_dashboard"))
        if user["rol"] == "ogretmen":
            return redirect(url_for("ogretmen_dashboard"))
        return redirect(url_for("ogrenci_dashboard"))

    return render_template("login.html")


@app.route("/kayit", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        rol = request.form.get("rol", "ogrenci")
        if rol not in ("ogrenci", "ogretmen"):
            rol = "ogrenci"
        email = request.form.get("email", "").strip().lower()
        sifre = request.form.get("sifre", "")
        ad_soyad = request.form.get("ad_soyad", "").strip()
        numara = request.form.get("numara", "").strip()
        sinif_raw = request.form.get("sinif", "").strip()
        sinif = int(sinif_raw) if sinif_raw.isdigit() else None

        if not email or not sifre or not ad_soyad:
            flash("Tüm alanlar gerekli", "danger")
            return render_template("register.html")

        if len(sifre) < 6:
            flash("Şifre en az 6 karakter olmalı", "danger")
            return render_template("register.html")

        mevcut = query_db(
            "SELECT id FROM kullanicilar WHERE lower(email) = ?",
            (email,),
            one=True,
        )
        if mevcut:
            flash("Bu email zaten kayıtlı", "danger")
            return render_template("register.html")

        sifre_hash = hash_password(sifre)

        query_db(
            """
            INSERT INTO kullanicilar
                (email, sifre_hash, ad_soyad, rol, numara, sinif, onaylandi)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (email, sifre_hash, ad_soyad, rol, numara or None, sinif),
            commit=True,
        )

        flash("Kayıt başarılı! Admin onayı bekleniyor.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/cikis")
def logout():
    session.clear()
    flash("Çıkış yapıldı", "info")
    return redirect(url_for("login"))


# ==================== ROUTES: PROFIL ====================

@app.route("/profil", methods=["GET", "POST"])
@login_required
def profil():
    user_id = session["user_id"]

    if request.method == "POST":
        ad_soyad = request.form.get("ad_soyad", "").strip()
        numara = request.form.get("numara", "").strip()
        sinif_raw = request.form.get("sinif", "").strip()
        yeni_sifre = request.form.get("yeni_sifre", "")

        if ad_soyad:
            query_db(
                "UPDATE kullanicilar SET ad_soyad = ? WHERE id = ?",
                (ad_soyad, user_id),
                commit=True,
            )
            session["ad_soyad"] = ad_soyad

        query_db(
            "UPDATE kullanicilar SET numara = ? WHERE id = ?",
            (numara or None, user_id),
            commit=True,
        )

        if session.get("rol") == "ogrenci":
            sinif = int(sinif_raw) if sinif_raw.isdigit() else None
            query_db(
                "UPDATE kullanicilar SET sinif = ? WHERE id = ?",
                (sinif, user_id),
                commit=True,
            )

        if yeni_sifre:
            if len(yeni_sifre) < 6:
                flash("Yeni şifre en az 6 karakter olmalı", "danger")
                return redirect(url_for("profil"))
            sifre_hash = hash_password(yeni_sifre)
            query_db(
                "UPDATE kullanicilar SET sifre_hash = ? WHERE id = ?",
                (sifre_hash, user_id),
                commit=True,
            )

        flash("Profil güncellendi", "success")
        return redirect(url_for("profil"))

    user = query_db("SELECT * FROM kullanicilar WHERE id = ?", (user_id,), one=True)
    return render_template("profil.html", user=user)


# ==================== ROUTES: OGRETMEN ====================

@app.route("/ogretmen")
@login_required
@role_required("ogretmen")
def ogretmen_dashboard():
    close_expired_sessions()
    ogretmen_id = session["user_id"]

    dersler = query_db(
        """
        SELECT d.id, d.ad, d.kod,
               (SELECT COUNT(*) FROM kayitlar WHERE ders_id = d.id) as ogrenci_sayisi
        FROM dersler d
        WHERE d.ogretmen_id = ?
        ORDER BY d.ad
        """,
        (ogretmen_id,),
    )

    aktif_oturumlar = query_db(
        """
        SELECT yo.id as oturum_id, d.ad as ders_adi, d.kod, yo.baslangic_tarihi,
               (SELECT COUNT(*) FROM yoklamalar WHERE oturum_id = yo.id) as katilimci_sayisi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        WHERE d.ogretmen_id = ? AND yo.aktif = 1
        ORDER BY yo.baslangic_tarihi DESC
        """,
        (ogretmen_id,),
    )

    return render_template(
        "ogretmen/dashboard.html",
        dersler=dersler,
        aktif_oturumlar=aktif_oturumlar,
    )


@app.route("/ogretmen/oturumlar")
@login_required
@role_required("ogretmen")
def ogretmen_oturumlar():
    ogretmen_id = session["user_id"]

    oturumlar = query_db(
        """
        SELECT yo.id as oturum_id, d.ad as ders_adi, d.kod,
               yo.baslangic_tarihi, yo.bitis_tarihi, yo.aktif,
               (SELECT COUNT(*) FROM yoklamalar WHERE oturum_id = yo.id) as katilimci_sayisi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        WHERE d.ogretmen_id = ?
        ORDER BY yo.baslangic_tarihi DESC
        """,
        (ogretmen_id,),
    )

    return render_template("ogretmen/oturumlar.html", oturumlar=oturumlar)


@app.route("/ogretmen/oturum/<int:oturum_id>")
@login_required
@role_required("ogretmen")
def ogretmen_oturum_detay(oturum_id):
    ogretmen_id = session["user_id"]

    oturum = query_db(
        """
        SELECT yo.id, yo.ders_id, yo.baslangic_tarihi, yo.bitis_tarihi, yo.aktif,
               d.ad as ders_adi, d.kod as ders_kod
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        WHERE yo.id = ? AND d.ogretmen_id = ?
        """,
        (oturum_id, ogretmen_id),
        one=True,
    )
    if not oturum:
        flash("Oturum bulunamadı", "danger")
        return redirect(url_for("ogretmen_oturumlar"))

    ogrenciler = query_db(
        """
        SELECT k.id, k.ad_soyad, k.numara, k.sinif,
               y.katilim_tarihi, y.yuz_dogrulandi
        FROM kayitlar ky
        JOIN kullanicilar k ON ky.ogrenci_id = k.id
        LEFT JOIN yoklamalar y ON y.ogrenci_id = k.id AND y.oturum_id = ?
        WHERE ky.ders_id = ?
        ORDER BY k.sinif, k.ad_soyad
        """,
        (oturum_id, oturum["ders_id"]),
    )

    katilan_sayisi = sum(1 for o in ogrenciler if o["katilim_tarihi"])

    return render_template(
        "ogretmen/oturum_detay.html",
        oturum=oturum,
        ogrenciler=ogrenciler,
        katilan_sayisi=katilan_sayisi,
        toplam_sayi=len(ogrenciler),
    )


@app.route("/ogretmen/oturum/<int:oturum_id>/csv")
@login_required
@role_required("ogretmen")
def ogretmen_oturum_csv(oturum_id):
    ogretmen_id = session["user_id"]

    oturum = query_db(
        """
        SELECT yo.id, yo.ders_id, yo.baslangic_tarihi,
               d.ad as ders_adi, d.kod as ders_kod
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        WHERE yo.id = ? AND d.ogretmen_id = ?
        """,
        (oturum_id, ogretmen_id),
        one=True,
    )
    if not oturum:
        flash("Oturum bulunamadı", "danger")
        return redirect(url_for("ogretmen_oturumlar"))

    ogrenciler = query_db(
        """
        SELECT k.ad_soyad, k.numara, k.sinif,
               y.katilim_tarihi, y.yuz_dogrulandi
        FROM kayitlar ky
        JOIN kullanicilar k ON ky.ogrenci_id = k.id
        LEFT JOIN yoklamalar y ON y.ogrenci_id = k.id AND y.oturum_id = ?
        WHERE ky.ders_id = ?
        ORDER BY k.sinif, k.ad_soyad
        """,
        (oturum_id, oturum["ders_id"]),
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["Ad Soyad", "Numara", "Sınıf", "Katılım Tarihi", "Yüz Doğrulandı"]
    )
    for ogrenci in ogrenciler:
        writer.writerow(
            [
                ogrenci["ad_soyad"],
                ogrenci["numara"] or "",
                ogrenci["sinif"] or "",
                ogrenci["katilim_tarihi"] or "",
                "Evet" if ogrenci["yuz_dogrulandi"] else "Hayır",
            ]
        )

    filename = f"yoklama_{oturum['ders_kod']}_{oturum_id}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/ogretmen/yoklama/baslat/<int:ders_id>", methods=["POST"])
@login_required
@role_required("ogretmen")
def yoklama_baslat(ders_id):
    close_expired_sessions()
    ogretmen_id = session["user_id"]

    ders = query_db(
        "SELECT id, ad FROM dersler WHERE id = ? AND ogretmen_id = ?",
        (ders_id, ogretmen_id),
        one=True,
    )
    if not ders:
        flash("Bu ders size ait değil", "danger")
        return redirect(url_for("ogretmen_dashboard"))

    aktif = query_db(
        "SELECT id FROM yoklama_oturumlari WHERE ders_id = ? AND aktif = 1",
        (ders_id,),
        one=True,
    )
    if aktif:
        flash("Bu dersin zaten aktif yoklaması var", "warning")
        return redirect(url_for("ogretmen_dashboard"))

    query_db(
        "INSERT INTO yoklama_oturumlari (ders_id, aktif) VALUES (?, 1)",
        (ders_id,),
        commit=True,
    )

    flash(f"{ders['ad']} için yoklama başlatıldı", "success")
    return redirect(url_for("ogretmen_dashboard"))


@app.route("/ogretmen/yoklama/bitir/<int:oturum_id>", methods=["POST"])
@login_required
@role_required("ogretmen")
def yoklama_bitir(oturum_id):
    ogretmen_id = session["user_id"]

    oturum = query_db(
        """
        SELECT yo.id, d.ad as ders_adi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        WHERE yo.id = ? AND d.ogretmen_id = ? AND yo.aktif = 1
        """,
        (oturum_id, ogretmen_id),
        one=True,
    )

    if not oturum:
        flash("Aktif oturum bulunamadı", "danger")
        return redirect(url_for("ogretmen_dashboard"))

    query_db(
        "UPDATE yoklama_oturumlari SET aktif = 0, bitis_tarihi = datetime('now') WHERE id = ?",
        (oturum_id,),
        commit=True,
    )

    sayac = query_db(
        "SELECT COUNT(*) as sayi FROM yoklamalar WHERE oturum_id = ?",
        (oturum_id,),
        one=True,
    )

    flash(
        f"{oturum['ders_adi']} yoklaması bitirildi. {sayac['sayi']} öğrenci katıldı.",
        "success",
    )
    return redirect(url_for("ogretmen_dashboard"))


# ==================== ROUTES: OGRENCI ====================

@app.route("/ogrenci")
@login_required
@role_required("ogrenci")
def ogrenci_dashboard():
    close_expired_sessions()
    ogrenci_id = session["user_id"]
    yuz_var = session.get("yuz_var", False)

    yoklamalar = query_db(
        """
        SELECT yo.id as oturum_id, d.ad as ders_adi, d.kod,
               k.ad_soyad as ogretmen_adi, yo.baslangic_tarihi,
               (SELECT COUNT(*) FROM yoklamalar WHERE oturum_id = yo.id AND ogrenci_id = ?) as katildi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        JOIN kayitlar ky ON d.id = ky.ders_id
        LEFT JOIN kullanicilar k ON d.ogretmen_id = k.id
        WHERE ky.ogrenci_id = ? AND yo.aktif = 1
        ORDER BY yo.baslangic_tarihi DESC
        """,
        (ogrenci_id, ogrenci_id),
    )

    return render_template(
        "ogrenci/dashboard.html",
        yoklamalar=yoklamalar,
        yuz_var=yuz_var,
    )


@app.route("/ogrenci/yoklama/gecmis")
@login_required
@role_required("ogrenci")
def ogrenci_yoklama_gecmis():
    ogrenci_id = session["user_id"]

    yoklamalar = query_db(
        """
        SELECT yo.id as oturum_id, d.ad as ders_adi, d.kod,
               yo.baslangic_tarihi, yo.bitis_tarihi,
               CASE WHEN y.id IS NULL THEN 0 ELSE 1 END as katildi,
               y.katilim_tarihi, y.yuz_dogrulandi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        JOIN kayitlar ky ON ky.ders_id = d.id
        LEFT JOIN yoklamalar y ON y.oturum_id = yo.id AND y.ogrenci_id = ?
        WHERE ky.ogrenci_id = ? AND yo.aktif = 0
        ORDER BY yo.baslangic_tarihi DESC
        LIMIT 100
        """,
        (ogrenci_id, ogrenci_id),
    )

    return render_template("ogrenci/gecmis.html", yoklamalar=yoklamalar)


@app.route("/ogrenci/yuz-kayit")
@login_required
@role_required("ogrenci")
def ogrenci_yuz_kayit():
    return render_template("ogrenci/yuz_kayit.html")


@app.route("/ogrenci/yuz-kayit/kaydet", methods=["POST"])
@login_required
@role_required("ogrenci")
def ogrenci_yuz_kaydet():
    user_id = session["user_id"]
    ad_soyad = session["ad_soyad"]

    image_samples = face_utils.capture_frames(
        sample_count=face_utils.ENROLL_SAMPLE_COUNT
    )
    if not image_samples:
        flash("Kameradan görüntü alınamadı", "danger")
        return redirect(url_for("ogrenci_yuz_kayit"))

    success, msg = face_utils.register_face(user_id, ad_soyad, image_samples)

    if success:
        import pickle

        data = face_utils.load_encodings()
        if user_id in data["user_ids"]:
            idx = data["user_ids"].index(user_id)
            encoding_bytes = pickle.dumps(data["encodings"][idx])
            query_db(
                "UPDATE kullanicilar SET yuz_encoding = ? WHERE id = ?",
                (encoding_bytes, user_id),
                commit=True,
            )

        session["yuz_var"] = True
        flash("Yüzünüz başarıyla kaydedildi!", "success")
        return redirect(url_for("ogrenci_dashboard"))

    flash(msg, "danger")
    return redirect(url_for("ogrenci_yuz_kayit"))


@app.route("/ogrenci/yoklama/<int:oturum_id>")
@login_required
@role_required("ogrenci")
def ogrenci_yoklama(oturum_id):
    ogrenci_id = session["user_id"]

    oturum = query_db(
        """
        SELECT yo.id, d.ad as ders_adi
        FROM yoklama_oturumlari yo
        JOIN dersler d ON yo.ders_id = d.id
        JOIN kayitlar ky ON d.id = ky.ders_id
        WHERE yo.id = ? AND yo.aktif = 1 AND ky.ogrenci_id = ?
        """,
        (oturum_id, ogrenci_id),
        one=True,
    )

    if not oturum:
        flash("Geçersiz yoklama oturumu", "danger")
        return redirect(url_for("ogrenci_dashboard"))

    return render_template("ogrenci/yoklama.html", oturum=oturum)


@app.route("/ogrenci/yoklama/<int:oturum_id>/katil", methods=["POST"])
@login_required
@role_required("ogrenci")
def ogrenci_yoklama_katil(oturum_id):
    ogrenci_id = session["user_id"]

    if not session.get("yuz_var"):
        flash("Yoklamaya katılmak için önce yüz kaydı yapın", "warning")
        return redirect(url_for("ogrenci_dashboard"))

    zaten = query_db(
        "SELECT id FROM yoklamalar WHERE oturum_id = ? AND ogrenci_id = ?",
        (oturum_id, ogrenci_id),
        one=True,
    )
    if zaten:
        flash("Bu yoklamaya zaten katıldınız", "warning")
        return redirect(url_for("ogrenci_dashboard"))

    image_samples = face_utils.capture_frames(
        sample_count=face_utils.VERIFY_SAMPLE_COUNT
    )
    if not image_samples:
        flash("Kameradan görüntü alınamadı", "danger")
        return redirect(url_for("ogrenci_yoklama", oturum_id=oturum_id))

    success, msg = face_utils.verify_face(ogrenci_id, image_samples)

    if success:
        try:
            query_db(
                "INSERT INTO yoklamalar (oturum_id, ogrenci_id, yuz_dogrulandi) VALUES (?, ?, 1)",
                (oturum_id, ogrenci_id),
                commit=True,
            )
        except sqlite3.IntegrityError:
            flash("Bu yoklamaya zaten katıldınız", "warning")
            return redirect(url_for("ogrenci_dashboard"))
        flash("Yoklamaya başarıyla katıldınız!", "success")
    else:
        flash(f"Yüz doğrulama başarısız: {msg}", "danger")
        return redirect(url_for("ogrenci_yoklama", oturum_id=oturum_id))

    return redirect(url_for("ogrenci_dashboard"))


# ==================== ROUTES: ADMIN ====================

@app.route("/admin")
@login_required
@role_required("admin")
def admin_dashboard():
    close_expired_sessions()
    kullanici_sayisi = query_db(
        "SELECT COUNT(*) as sayi FROM kullanicilar",
        one=True,
    )["sayi"]
    ders_sayisi = query_db(
        "SELECT COUNT(*) as sayi FROM dersler",
        one=True,
    )["sayi"]
    bekleyen = query_db(
        "SELECT COUNT(*) as sayi FROM kullanicilar WHERE onaylandi = 0",
        one=True,
    )["sayi"]

    return render_template(
        "admin/dashboard.html",
        kullanici_sayisi=kullanici_sayisi,
        ders_sayisi=ders_sayisi,
        bekleyen=bekleyen,
    )


@app.route("/admin/kullanicilar")
@login_required
@role_required("admin")
def admin_kullanicilar():
    kullanicilar = query_db(
        """
        SELECT id, email, ad_soyad, rol, onaylandi, numara, sinif, olusturma_tarihi
        FROM kullanicilar
        ORDER BY rol, ad_soyad
        """
    )
    return render_template("admin/kullanicilar.html", kullanicilar=kullanicilar)


@app.route("/admin/kullanici/onayla/<int:kullanici_id>", methods=["POST"])
@login_required
@role_required("admin")
def admin_kullanici_onayla(kullanici_id):
    query_db(
        "UPDATE kullanicilar SET onaylandi = 1 WHERE id = ?",
        (kullanici_id,),
        commit=True,
    )
    flash("Kullanıcı onaylandı", "success")
    return redirect(url_for("admin_kullanicilar"))


@app.route("/admin/dersler")
@login_required
@role_required("admin")
def admin_dersler():
    dersler = query_db(
        """
        SELECT d.id, d.ad, d.kod, k.ad_soyad as ogretmen_adi,
               (SELECT COUNT(*) FROM kayitlar WHERE ders_id = d.id) as ogrenci_sayisi
        FROM dersler d
        LEFT JOIN kullanicilar k ON d.ogretmen_id = k.id
        ORDER BY d.ad
        """
    )
    ogretmenler = query_db(
        "SELECT id, ad_soyad FROM kullanicilar WHERE rol = 'ogretmen' AND onaylandi = 1"
    )
    return render_template("admin/dersler.html", dersler=dersler, ogretmenler=ogretmenler)


@app.route("/admin/ders/ekle", methods=["POST"])
@login_required
@role_required("admin")
def admin_ders_ekle():
    ad = request.form.get("ad", "").strip()
    kod = request.form.get("kod", "").strip()
    ogretmen_id = request.form.get("ogretmen_id")

    if not ad or not kod:
        flash("Ders adı ve kodu gerekli", "danger")
        return redirect(url_for("admin_dersler"))

    try:
        query_db(
            "INSERT INTO dersler (ad, kod, ogretmen_id) VALUES (?, ?, ?)",
            (ad, kod, ogretmen_id if ogretmen_id else None),
            commit=True,
        )
        flash("Ders eklendi", "success")
    except sqlite3.IntegrityError:
        flash("Bu ders kodu zaten var", "danger")

    return redirect(url_for("admin_dersler"))


@app.route("/admin/ders/<int:ders_id>")
@login_required
@role_required("admin")
def admin_ders_detay(ders_id):
    ders = query_db("SELECT * FROM dersler WHERE id = ?", (ders_id,), one=True)
    if not ders:
        flash("Ders bulunamadı", "danger")
        return redirect(url_for("admin_dersler"))

    ogretmenler = query_db(
        "SELECT id, ad_soyad FROM kullanicilar WHERE rol = 'ogretmen' AND onaylandi = 1"
    )

    kayitli = query_db(
        """
        SELECT k.id, kul.ad_soyad, kul.numara, kul.sinif
        FROM kayitlar k
        JOIN kullanicilar kul ON k.ogrenci_id = kul.id
        WHERE k.ders_id = ?
        ORDER BY kul.ad_soyad
        """,
        (ders_id,),
    )

    kayitsiz = query_db(
        """
        SELECT id, ad_soyad, numara, sinif
        FROM kullanicilar
        WHERE rol = 'ogrenci' AND onaylandi = 1
          AND id NOT IN (SELECT ogrenci_id FROM kayitlar WHERE ders_id = ?)
        ORDER BY sinif, ad_soyad
        """,
        (ders_id,),
    )

    siniflar = query_db(
        """
        SELECT DISTINCT sinif FROM kullanicilar
        WHERE rol = 'ogrenci' AND onaylandi = 1 AND sinif IS NOT NULL
        ORDER BY sinif
        """
    )

    return render_template(
        "admin/ders_detay.html",
        ders=ders,
        ogretmenler=ogretmenler,
        kayitli=kayitli,
        kayitsiz=kayitsiz,
        siniflar=siniflar,
    )


@app.route("/admin/ders/<int:ders_id>/ogretmen", methods=["POST"])
@login_required
@role_required("admin")
def admin_ders_ogretmen_ata(ders_id):
    ogretmen_id = request.form.get("ogretmen_id")
    query_db(
        "UPDATE dersler SET ogretmen_id = ? WHERE id = ?",
        (ogretmen_id if ogretmen_id else None, ders_id),
        commit=True,
    )
    flash("Öğretmen atandı", "success")
    return redirect(url_for("admin_ders_detay", ders_id=ders_id))


@app.route("/admin/ders/<int:ders_id>/ogrenci-ekle", methods=["POST"])
@login_required
@role_required("admin")
def admin_ders_ogrenci_ekle(ders_id):
    ogrenci_id = request.form.get("ogrenci_id")
    if ogrenci_id:
        try:
            query_db(
                "INSERT INTO kayitlar (ogrenci_id, ders_id) VALUES (?, ?)",
                (ogrenci_id, ders_id),
                commit=True,
            )
            flash("Öğrenci eklendi", "success")
        except sqlite3.IntegrityError:
            flash("Bu öğrenci zaten kayıtlı", "warning")
    return redirect(url_for("admin_ders_detay", ders_id=ders_id))


@app.route("/admin/ders/<int:ders_id>/sinif-ekle", methods=["POST"])
@login_required
@role_required("admin")
def admin_ders_sinif_ekle(ders_id):
    sinif = request.form.get("sinif")
    if sinif:
        ogrenciler = query_db(
            """
            SELECT id FROM kullanicilar
            WHERE rol = 'ogrenci' AND onaylandi = 1 AND sinif = ?
              AND id NOT IN (SELECT ogrenci_id FROM kayitlar WHERE ders_id = ?)
            """,
            (sinif, ders_id),
        )

        eklenen = 0
        for ogrenci in ogrenciler:
            try:
                query_db(
                    "INSERT INTO kayitlar (ogrenci_id, ders_id) VALUES (?, ?)",
                    (ogrenci["id"], ders_id),
                    commit=True,
                )
                eklenen += 1
            except sqlite3.IntegrityError:
                pass

        flash(f"{sinif}. sınıftan {eklenen} öğrenci eklendi", "success")
    return redirect(url_for("admin_ders_detay", ders_id=ders_id))


@app.route("/admin/kayit-sil/<int:kayit_id>", methods=["POST"])
@login_required
@role_required("admin")
def admin_kayit_sil(kayit_id):
    kayit = query_db(
        "SELECT ders_id FROM kayitlar WHERE id = ?",
        (kayit_id,),
        one=True,
    )
    if kayit:
        query_db(
            "DELETE FROM kayitlar WHERE id = ?",
            (kayit_id,),
            commit=True,
        )
        flash("Öğrenci dersten çıkarıldı", "success")
        return redirect(url_for("admin_ders_detay", ders_id=kayit["ders_id"]))
    return redirect(url_for("admin_dersler"))


# ==================== ROUTES: KAMERA ====================

@app.route("/video_feed")
@login_required
def video_feed():
    return Response(
        face_utils.generate_frames(),
        mimetype="multipart/x-mixed-replace; boundary=frame",
    )


# ==================== MAIN ====================

if __name__ == "__main__":
    with app.app_context():
        init_db()
    print("Yoklama Web Sistemi başlatılıyor...")
    print("http://localhost:5000")
    print("Admin: admin@yoklama.com / admin123")
    app.run(debug=True, host="127.0.0.1", port=5000)
