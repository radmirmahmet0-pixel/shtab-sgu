import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

# ==================== КОНФИГУРАЦИЯ СЕРВЕРА ====================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "shtab_sgu.db")
INDEX_HTML_PATH = os.path.join(BASE_DIR, "index.html")

# Секретный ключ для подписи токенов (при перезапуске без env генерируется новый,
# либо задается через переменную окружения SHTAB_SECRET_KEY)
SECRET_KEY = os.environ.get("SHTAB_SECRET_KEY") or secrets.token_hex(32)
TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 дней

app = FastAPI(title="Штаб СГУ — Серверная база данных", version="1.0.0")

# Разрешаем запросы с локальных адресов и туннелей
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==================== МОДЕЛИ ДАННЫХ (PYDANTIC) ====================
class RegisterRequest(BaseModel):
    fullName: str = Field(..., min_length=3, max_length=150)
    faculty: str = Field(..., min_length=2, max_length=150)
    email: str = Field(..., min_length=5, max_length=150)
    password: str = Field(..., min_length=6, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=150)
    password: str = Field(..., min_length=1, max_length=128)


class ApplicationCreateRequest(BaseModel):
    fullName: str = Field(..., min_length=3, max_length=150)
    faculty: str = Field(..., min_length=2, max_length=150)
    courseGroup: Optional[str] = Field(default="Не указано", max_length=100)
    phone: str = Field(..., min_length=5, max_length=40)
    social: str = Field(..., min_length=2, max_length=120)
    email: Optional[str] = Field(default="", max_length=150)
    directions: List[str] = Field(..., min_length=1)
    skills: Optional[str] = Field(default="—", max_length=2000)
    consent: bool = Field(...)


class StatusUpdateRequest(BaseModel):
    status: str = Field(...)


# ==================== БЕЗОПАСНОСТЬ И ТОКЕНЫ ====================
def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Хеширует пароль с использованием PBKDF2-HMAC-SHA256 и случайной соли."""
    if not salt:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Проверяет пароль против сохраненного хеша с солью."""
    try:
        salt, original_digest = stored_hash.split("$", 1)
        computed_digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            120_000,
        ).hex()
        return hmac.compare_digest(computed_digest, original_digest)
    except Exception:
        return False


def create_session_token(user_id: str, role: str) -> str:
    """Создает подписанный токен сессии (payload_b64.signature)."""
    payload = {
        "uid": user_id,
        "role": role,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    raw_payload = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    import base64

    payload_b64 = base64.urlsafe_b64encode(raw_payload).decode("utf-8").rstrip("=")
    signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{signature}"


def decode_session_token(token: str) -> Optional[Dict[str, Any]]:
    """Проверяет подпись и срок действия токена."""
    try:
        import base64

        parts = token.split(".")
        if len(parts) != 2:
            return None
        payload_b64, signature = parts
        expected_sig = hmac.new(
            SECRET_KEY.encode("utf-8"),
            payload_b64.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return None

        padding = "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def sanitize_cell(value: str) -> str:
    """Защищает строковые значения от формул/инъекций при экспорте в таблицы."""
    s = str(value or "").strip()
    if s.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + s
    return s


# ==================== РАБОТА С БАЗОЙ ДАННЫХ SQLITE ====================
def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Инициализирует таблицы SQLite и создает демо-аккаунты/заявки при первом запуске."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                faculty TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS applications (
                id TEXT PRIMARY KEY,
                user_id TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                full_name TEXT NOT NULL,
                faculty TEXT NOT NULL,
                course_group TEXT NOT NULL,
                phone TEXT NOT NULL,
                social TEXT NOT NULL,
                email TEXT NOT NULL,
                directions_json TEXT NOT NULL,
                skills TEXT NOT NULL
            )
            """
        )
        conn.commit()

        # Проверяем наличие пользователей
        user_count = cur.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        if user_count == 0:
            now_str = time.strftime("%d.%m.%Y, %H:%M")
            seed_users = [
                (
                    "user-admin-1",
                    "Администратор Штаба СГУ",
                    "admin@sgu.ru",
                    hash_password("admin123"),
                    "Управление воспитательной работы СГУ",
                    "admin",
                    now_str,
                ),
                (
                    "user-student-1",
                    "Козлов Дмитрий Андреевич",
                    "student@sgu.ru",
                    hash_password("123456"),
                    "Институт истории и международных отношений",
                    "user",
                    now_str,
                ),
            ]
            cur.executemany(
                """
                INSERT INTO users (id, full_name, email, password_hash, faculty, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                seed_users,
            )
            conn.commit()

        # Проверяем наличие заявок
        app_count = cur.execute("SELECT COUNT(*) AS cnt FROM applications").fetchone()["cnt"]
        if app_count == 0:
            seed_apps = [
                (
                    "demo-1",
                    None,
                    "approved",
                    "04.12.2026, 14:20",
                    "Смирнова Алина Сергеевна",
                    "Факультет КНиИТ",
                    "2 курс, 241 группа",
                    "+7 (917) 452-18-90",
                    "@alina_smirnova",
                    "smirnova.as@sgu.ru",
                    json.dumps(["Организация мероприятий", "Медиа и PR"], ensure_ascii=False),
                    "Опыт ведения соцсетей студсовета, базовый монтаж видео и фотосъемка.",
                ),
                (
                    "demo-2",
                    "user-student-1",
                    "pending",
                    "05.12.2026, 09:45",
                    "Козлов Дмитрий Андреевич",
                    "Институт истории и международных отношений",
                    "3 курс, 312 группа",
                    "+7 (927) 810-33-12",
                    "vk.com/dmitry_kozlov",
                    "student@sgu.ru",
                    json.dumps(["Волонтерство", "Проектная деятельность"], ensure_ascii=False),
                    "Есть волонтерская книжка (120 часов), участвовал в организации Дня первокурсника.",
                ),
            ]
            cur.executemany(
                """
                INSERT INTO applications (
                    id, user_id, status, created_at, full_name, faculty,
                    course_group, phone, social, email, directions_json, skills
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                seed_apps,
            )
            conn.commit()
    finally:
        conn.close()


init_db()


# ==================== ЗАВИСИМОСТИ АВТОРИЗАЦИИ ====================
def get_optional_user(authorization: Optional[str] = Header(default=None)) -> Optional[Dict[str, Any]]:
    """Возвращает пользователя из БД, если передан валидный Bearer-токен, иначе None."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_session_token(token)
    if not payload:
        return None

    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, full_name, email, faculty, role FROM users WHERE id = ?",
            (payload["uid"],),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "fullName": row["full_name"],
            "email": row["email"],
            "faculty": row["faculty"],
            "role": row["role"],
        }
    finally:
        conn.close()


def require_user(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    """Требует авторизованного пользователя."""
    if not user:
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    return user


def require_admin(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    """Требует прав администратора на стороне сервера."""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Доступ разрешен только администраторам")
    return user


def row_to_application(row: sqlite3.Row) -> Dict[str, Any]:
    try:
        directions = json.loads(row["directions_json"])
        if not isinstance(directions, list):
            directions = []
    except Exception:
        directions = []

    return {
        "id": row["id"],
        "userId": row["user_id"],
        "status": row["status"],
        "createdAt": row["created_at"],
        "fullName": row["full_name"],
        "faculty": row["faculty"],
        "courseGroup": row["course_group"],
        "phone": row["phone"],
        "social": row["social"],
        "email": row["email"],
        "directions": directions,
        "skills": row["skills"],
    }


# ==================== ЭНДПОИНТЫ ФРОНТЕНДА И API ====================
@app.get("/")
def serve_index():
    """Отдает главный HTML-файл интерфейса."""
    if os.path.exists(INDEX_HTML_PATH):
        return FileResponse(INDEX_HTML_PATH, media_type="text/html; charset=utf-8")
    return JSONResponse(
        content={
            "status": "ok",
            "message": f"Сервер Штаба СГУ запущен. Поместите index.html в папку: {BASE_DIR}",
        },
        media_type="application/json; charset=utf-8",
    )


@app.get("/api/health")
def health_check():
    return JSONResponse(
        content={"status": "ok", "service": "shtab-sgu-backend", "index_found": os.path.exists(INDEX_HTML_PATH)},
        media_type="application/json; charset=utf-8",
    )


@app.post("/api/auth/register", status_code=201)
def register_user(req: RegisterRequest):
    full_name = sanitize_cell(req.fullName)
    faculty = sanitize_cell(req.faculty)
    email = req.email.strip().lower()

    if len(full_name.split()) < 2:
        raise HTTPException(status_code=400, detail="Введите фамилию и имя полностью.")
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Укажите корректный Email.")

    conn = get_db_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?",
            (email,),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Аккаунт с таким Email уже зарегистрирован.")

        user_id = f"user-{int(time.time() * 1000)}-{secrets.token_hex(3)}"
        created_at = time.strftime("%d.%m.%Y, %H:%M")
        password_hash = hash_password(req.password)

        conn.execute(
            """
            INSERT INTO users (id, full_name, email, password_hash, faculty, role, created_at)
            VALUES (?, ?, ?, ?, ?, 'user', ?)
            """,
            (user_id, full_name, email, password_hash, faculty, created_at),
        )
        conn.commit()

        user_obj = {
            "id": user_id,
            "fullName": full_name,
            "email": email,
            "faculty": faculty,
            "role": "user",
        }
        token = create_session_token(user_id, "user")
        return {"token": token, "user": user_obj}
    finally:
        conn.close()


@app.post("/api/auth/login")
def login_user(req: LoginRequest):
    email = req.email.strip().lower()
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, full_name, email, password_hash, faculty, role FROM users WHERE LOWER(email) = ?",
            (email,),
        ).fetchone()
        if not row or not verify_password(req.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Неверный Email или пароль.")

        user_obj = {
            "id": row["id"],
            "fullName": row["full_name"],
            "email": row["email"],
            "faculty": row["faculty"],
            "role": row["role"],
        }
        token = create_session_token(row["id"], row["role"])
        return {"token": token, "user": user_obj}
    finally:
        conn.close()


@app.get("/api/auth/me")
def get_me(user: Dict[str, Any] = Depends(require_user)):
    return {"user": user}


# --- Заявки / Анкеты ---
@app.post("/api/applications", status_code=201)
def create_application(req: ApplicationCreateRequest, current_user: Optional[Dict[str, Any]] = Depends(get_optional_user)):
    full_name = sanitize_cell(req.fullName)
    faculty = sanitize_cell(req.faculty)
    course_group = sanitize_cell(req.courseGroup or "Не указано")
    phone = sanitize_cell(req.phone)
    social = sanitize_cell(req.social)
    skills = sanitize_cell(req.skills or "—")

    if len(full_name.split()) < 2:
        raise HTTPException(status_code=400, detail="Укажите ФИО полностью.")
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) < 10:
        raise HTTPException(status_code=400, detail="Укажите корректный номер телефона.")
    if not req.consent:
        raise HTTPException(status_code=400, detail="Необходимо согласие на обработку персональных данных.")

    clean_directions = [sanitize_cell(d) for d in req.directions if str(d).strip()]
    if not clean_directions:
        raise HTTPException(status_code=400, detail="Выберите хотя бы одно направление.")

    email = (req.email or "").strip().lower()
    if not email and current_user:
        email = current_user["email"]
    if not email:
        email = "Не указан"

    app_id = f"app-{int(time.time() * 1000)}-{secrets.token_hex(3)}"
    created_at = time.strftime("%d.%m.%Y, %H:%M")
    user_id = current_user["id"] if current_user else None

    conn = get_db_connection()
    try:
        conn.execute(
            """
            INSERT INTO applications (
                id, user_id, status, created_at, full_name, faculty,
                course_group, phone, social, email, directions_json, skills
            )
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                app_id,
                user_id,
                created_at,
                full_name,
                faculty,
                course_group,
                phone,
                social,
                email,
                json.dumps(clean_directions, ensure_ascii=False),
                skills,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        return {"application": row_to_application(row)}
    finally:
        conn.close()


@app.get("/api/applications/my")
def get_my_applications(user: Dict[str, Any] = Depends(require_user)):
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM applications
            WHERE user_id = ? OR LOWER(email) = ?
            ORDER BY rowid DESC
            """,
            (user["id"], user["email"].lower()),
        ).fetchall()
        return {"applications": [row_to_application(r) for r in rows]}
    finally:
        conn.close()


@app.delete("/api/applications/{app_id}/withdraw")
def withdraw_my_application(app_id: str, user: Dict[str, Any] = Depends(require_user)):
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Заявка не найдена.")
        is_owner = (row["user_id"] == user["id"]) or (row["email"].lower() == user["email"].lower())
        if not is_owner:
            raise HTTPException(status_code=403, detail="Нет прав на отзыв этой заявки.")
        if row["status"] != "pending":
            raise HTTPException(status_code=400, detail="Отозвать можно только заявку в статусе «На рассмотрении».")

        conn.execute("DELETE FROM applications WHERE id = ?", (app_id,))
        conn.commit()
        return {"ok": True, "id": app_id}
    finally:
        conn.close()


# --- Административные эндпоинты (только роль admin) ---
@app.get("/api/admin/applications")
def admin_list_applications(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM applications ORDER BY rowid DESC").fetchall()
        return {"applications": [row_to_application(r) for r in rows]}
    finally:
        conn.close()


@app.patch("/api/admin/applications/{app_id}/status")
def admin_update_status(app_id: str, req: StatusUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)):
    if req.status not in ("pending", "approved", "rejected"):
        raise HTTPException(status_code=400, detail="Недопустимый статус.")

    conn = get_db_connection()
    try:
        cur = conn.execute("UPDATE applications SET status = ? WHERE id = ?", (req.status, app_id))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Заявка не найдена.")
        return {"ok": True, "id": app_id, "status": req.status}
    finally:
        conn.close()


@app.delete("/api/admin/applications/{app_id}")
def admin_delete_application(app_id: str, _admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_db_connection()
    try:
        cur = conn.execute("DELETE FROM applications WHERE id = ?", (app_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Заявка не найдена.")
        return {"ok": True, "id": app_id}
    finally:
        conn.close()


@app.get("/api/admin/users")
def admin_list_users(_admin: Dict[str, Any] = Depends(require_admin)):
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT id, full_name, email, faculty, role FROM users ORDER BY rowid ASC").fetchall()
        users = [
            {
                "id": r["id"],
                "fullName": r["full_name"],
                "email": r["email"],
                "faculty": r["faculty"],
                "role": r["role"],
            }
            for r in rows
        ]
        return {"users": users}
    finally:
        conn.close()


@app.patch("/api/admin/users/{user_id}/role")
def admin_toggle_role(user_id: str, admin: Dict[str, Any] = Depends(require_admin)):
    if user_id == admin["id"]:
        raise HTTPException(status_code=400, detail="Нельзя изменить собственную роль.")

    conn = get_db_connection()
    try:
        row = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Пользователь не найден.")
        new_role = "user" if row["role"] == "admin" else "admin"
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        return {"ok": True, "id": user_id, "role": new_role}
    finally:
        conn.close()


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: str, admin: Dict[str, Any] = Depends(require_admin)):
    if user_id == admin["id"]:
        raise HTTPException(status_code=400, detail="Нельзя удалить собственный аккаунт администратора.")

    conn = get_db_connection()
    try:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Пользователь не найден.")
        return {"ok": True, "id": user_id}
    finally:
        conn.close()


if __name__ == "__main__":
    import uvicorn

    # Запускаем на 0.0.0.0:8000, чтобы сервер был доступен и с самого ноутбука, и из локальной сети
    uvicorn.run(app, host="0.0.0.0", port=8000)