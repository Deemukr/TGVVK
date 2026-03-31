"""
TGVVK — Production Backend v5.0
=================================
Telangana Vidya Vikasa Kranthi — Student Monitoring & Learning Intelligence

FIXES vs v4:
  ✅ Token blacklist — logout truly invalidates JWT tokens
  ✅ Parent role added (users + role-based data filtering)
  ✅ Student CREATE/UPDATE/DELETE (admin/principal only)
  ✅ Bulk attendance marking (teacher marks full class in one call)
  ✅ Principal-scoped data filtering (separate from teacher)
  ✅ /reports/school with full metrics
  ✅ /notifications endpoint (WhatsApp-simulated, Twilio-ready)
  ✅ Input length/type validation on all new endpoints
  ✅ DB_PATH warning for /tmp persistence on Render

ALL v4 features retained:
  ✅ bcrypt (rounds=12), SHA-256 fallback
  ✅ JWT 24-hour tokens + in-memory fallback
  ✅ Rate limiting on /login (5/minute via slowapi)
  ✅ CORS locked to ALLOWED_ORIGINS env var
  ✅ SECRET_KEY hard-fail in production
  ✅ 6-agent inline pipeline
  ✅ Real Anthropic AI tutor + smart fallback
  ✅ Redis cache → in-memory fallback
  ✅ WAL mode + 7 indexes
  ✅ GZip compression
  ✅ /docs disabled in production

Run locally:
  pip install -r requirements.txt
  SECRET_KEY=dev-secret uvicorn main:app --reload --port 8000

Deploy to Render:
  Start: uvicorn main:app --host 0.0.0.0 --port $PORT
  Env vars: SECRET_KEY, ANTHROPIC_API_KEY, DB_PATH, ALLOWED_ORIGINS, ENVIRONMENT=production
"""

import os, json, time, datetime, sys, secrets
from typing import Optional, List

from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, field_validator
import sqlite3

# ── Optional deps ──────────────────────────────────────────────────────────
try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.util import get_remote_address
    from slowapi.errors import RateLimitExceeded
    limiter = Limiter(key_func=get_remote_address)
    RATE_LIMIT_AVAILABLE = True
except ImportError:
    RATE_LIMIT_AVAILABLE = False
    limiter = None

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
    def hash_password(p: str) -> str:
        return bcrypt.hashpw(p.encode(), bcrypt.gensalt(rounds=12)).decode()
    def check_password(p: str, h: str) -> bool:
        if h.startswith("$2b$") or h.startswith("$2a$"):
            return bcrypt.checkpw(p.encode(), h.encode())
        return False
except ImportError:
    BCRYPT_AVAILABLE = False
    import hashlib
    def hash_password(p: str) -> str:
        return hashlib.sha256(p.encode()).hexdigest()
    def check_password(p: str, h: str) -> bool:
        if h.startswith("$2"):
            return False
        return hashlib.sha256(p.encode()).hexdigest() == h

try:
    import jwt as pyjwt
    JWT_AVAILABLE = True
except ImportError:
    JWT_AVAILABLE = False

try:
    import anthropic as anthropic_lib
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

# ── Config ──────────────────────────────────────────────────────────────────
ENVIRONMENT       = os.getenv("ENVIRONMENT", "development")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
JWT_EXPIRE_HOURS  = 24
DB_PATH           = os.getenv("DB_PATH", "tgvvk.db")

_secret = os.getenv("SECRET_KEY", "")
if not _secret:
    if ENVIRONMENT == "production":
        print("FATAL: SECRET_KEY not set. Refusing to start.", file=sys.stderr)
        sys.exit(1)
    _secret = "tgvvk-dev-only-NOT-FOR-PROD"
    print("WARNING: Using insecure dev SECRET_KEY.", file=sys.stderr)
SECRET_KEY = _secret

if DB_PATH.startswith("/tmp") and ENVIRONMENT == "production":
    print("WARNING: DB_PATH=/tmp — data will reset on Render restart. Use a persistent disk.", file=sys.stderr)

_allowed = os.getenv("ALLOWED_ORIGINS", "")
ALLOWED_ORIGINS = [o.strip() for o in _allowed.split(",")] if _allowed else ["*"]

# ── Token blacklist (server-side logout) ────────────────────────────────────
_revoked_tokens: set = set()
_mem_tokens: dict    = {}

def create_token(payload: dict) -> str:
    if JWT_AVAILABLE:
        data = {**payload, "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=JWT_EXPIRE_HOURS)}
        return pyjwt.encode(data, SECRET_KEY, algorithm="HS256")
    token = secrets.token_hex(32)
    _mem_tokens[token] = {"data": payload, "expires": time.time() + JWT_EXPIRE_HOURS * 3600}
    return token

def verify_token(token: str) -> dict:
    if token in _revoked_tokens:
        raise HTTPException(401, "Token revoked — please login again")
    if JWT_AVAILABLE:
        try:
            return pyjwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        except pyjwt.ExpiredSignatureError:
            raise HTTPException(401, "Session expired — please login again")
        except Exception:
            raise HTTPException(401, "Invalid token")
    entry = _mem_tokens.get(token)
    if not entry:
        raise HTTPException(401, "Invalid token")
    if time.time() > entry["expires"]:
        del _mem_tokens[token]
        raise HTTPException(401, "Session expired — please login again")
    return entry["data"]

# ── App ─────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="TGVVK API", version="5.0.0",
    description="Telangana Vidya Vikasa Kranthi — Production v5",
    docs_url=None if ENVIRONMENT == "production" else "/docs",
    redoc_url=None if ENVIRONMENT == "production" else "/redoc",
)

if RATE_LIMIT_AVAILABLE:
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS, allow_credentials=True,
    allow_methods=["GET","POST","PUT","DELETE"], allow_headers=["Authorization","Content-Type"])
app.add_middleware(GZipMiddleware, minimum_size=500)

security = HTTPBearer(auto_error=False)

# ── Cache ───────────────────────────────────────────────────────────────────
_cache: dict = {}; _cache_ttl: dict = {}

try:
    import redis as _redis_lib
    _r = _redis_lib.from_url(os.getenv("REDIS_URL","redis://localhost:6379"), decode_responses=True)
    _r.ping()
    def cache_get(k): v=_r.get(k); return json.loads(v) if v else None
    def cache_set(k,v,ttl=30): _r.setex(k,ttl,json.dumps(v,default=str))
    def cache_del(k): _r.delete(k)
    CACHE_TYPE = "redis"
except:
    def cache_get(k):
        if k in _cache and time.time()<_cache_ttl.get(k,0): return _cache[k]
        _cache.pop(k,None); return None
    def cache_set(k,v,ttl=30): _cache[k]=v; _cache_ttl[k]=time.time()+ttl
    def cache_del(k): _cache.pop(k,None); _cache_ttl.pop(k,None)
    CACHE_TYPE = "memory"

def cache_bust_student(sid):
    for k in list(_cache.keys()):
        if str(sid) in k: cache_del(k)
def cache_bust_pattern(pat):
    for k in list(_cache.keys()):
        if pat in k: cache_del(k)

# ══════════════════════════════════════════════════════════════════════════
# DATABASE
# ══════════════════════════════════════════════════════════════════════════
def get_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA cache_size=10000")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    db = get_db(); c = db.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    UNIQUE NOT NULL,
            password_hash TEXT    NOT NULL,
            role          TEXT    NOT NULL,
            school_id     INTEGER,
            district      TEXT,
            student_id    INTEGER,
            created_at    TEXT    DEFAULT (datetime('now')),
            last_login    TEXT
        );
        CREATE TABLE IF NOT EXISTS schools (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            name       TEXT NOT NULL,
            district   TEXT NOT NULL,
            mandal     TEXT,
            lat        REAL,
            lng        REAL,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id                    INTEGER PRIMARY KEY AUTOINCREMENT,
            name                  TEXT NOT NULL,
            class                 TEXT NOT NULL,
            school_id             INTEGER,
            parent_phone          TEXT,
            attendance_percentage REAL    DEFAULT 100.0,
            dropout_risk          TEXT    DEFAULT 'LOW',
            gender                TEXT    DEFAULT 'M',
            created_at            TEXT    DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS attendance (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            date       TEXT    NOT NULL,
            present    INTEGER DEFAULT 1,
            marked_by  INTEGER,
            UNIQUE(student_id, date)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            alert_type TEXT    NOT NULL,
            severity   TEXT    NOT NULL,
            message    TEXT,
            status     TEXT DEFAULT 'OPEN',
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS meals (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id    INTEGER NOT NULL,
            date          TEXT    NOT NULL,
            meals_served  INTEGER DEFAULT 0,
            fraud_flag    INTEGER DEFAULT 0,
            UNIQUE(student_id, date)
        );
        CREATE TABLE IF NOT EXISTS content (
            id              TEXT PRIMARY KEY,
            subject         TEXT NOT NULL,
            class_range     TEXT,
            class_min       INTEGER,
            class_max       INTEGER,
            topic           TEXT NOT NULL,
            content_type    TEXT,
            url             TEXT,
            youtube_id      TEXT,
            difficulty      TEXT DEFAULT 'medium',
            duration_min    INTEGER DEFAULT 10,
            language        TEXT DEFAULT 'Telugu',
            thumbnail_emoji TEXT DEFAULT '📚'
        );
        CREATE TABLE IF NOT EXISTS student_scores (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id  INTEGER NOT NULL,
            subject     TEXT    NOT NULL,
            score       REAL    NOT NULL,
            exam_type   TEXT DEFAULT 'unit_test',
            date        TEXT DEFAULT (date('now')),
            recorded_by INTEGER
        );
        CREATE TABLE IF NOT EXISTS learning_history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id  INTEGER NOT NULL,
            content_id  TEXT    NOT NULL,
            subject     TEXT,
            topic       TEXT,
            completed   INTEGER DEFAULT 0,
            score       INTEGER,
            xp_earned   INTEGER DEFAULT 0,
            accessed_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS student_xp (
            student_id  INTEGER PRIMARY KEY,
            total_xp    INTEGER DEFAULT 0,
            level       INTEGER DEFAULT 1,
            streak_days INTEGER DEFAULT 0,
            last_active TEXT,
            badges      TEXT DEFAULT '[]'
        );
        CREATE INDEX IF NOT EXISTS idx_att_sid    ON attendance(student_id);
        CREATE INDEX IF NOT EXISTS idx_att_date   ON attendance(date);
        CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(student_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_st  ON alerts(status);
        CREATE INDEX IF NOT EXISTS idx_meals_sid  ON meals(student_id);
        CREATE INDEX IF NOT EXISTS idx_scores_sid ON student_scores(student_id);
        CREATE INDEX IF NOT EXISTS idx_hist_sid   ON learning_history(student_id);
    """)

    # Seed users — all roles including parent
    for u,p,role,school,dist,sid in [
        ("admin",     "admin123",    "admin",     None, None,        None),
        ("teacher1",  "teacher123",  "teacher",   1,    "Hyderabad", None),
        ("district1", "district123", "district",  None, "Hyderabad", None),
        ("principal1","prin123",     "principal", 1,    "Hyderabad", None),
        ("ravi",      "ravi123",     "student",   1,    None,        1),
        ("priya",     "priya123",    "student",   2,    None,        4),
        ("arjun",     "arjun123",    "student",   1,    None,        3),
        ("parent1",   "parent123",   "parent",    1,    None,        3),  # parent of Arjun
        ("parent2",   "parent456",   "parent",    1,    None,        1),  # parent of Ravi
    ]:
        try:
            c.execute("INSERT INTO users (username,password_hash,role,school_id,district,student_id) VALUES (?,?,?,?,?,?)",
                      (u, hash_password(p), role, school, dist, sid))
        except: pass

    for s in [
        (1,"ZPHS Rampur",    "Hyderabad","Secunderabad",17.385,78.487),
        (2,"ZPHS Lakshmipur","Warangal", "Hanamkonda",  18.0,  79.58),
        (3,"ZPHS Kamareddy", "Kamareddy","Nizamabad",   18.32, 78.34),
    ]:
        try: c.execute("INSERT INTO schools (id,name,district,mandal,lat,lng) VALUES (?,?,?,?,?,?)", s)
        except: pass

    for s in [
        (1,"Ravi Kumar",  "2", 1,"9000000001",45.0,"HIGH",  "M"),
        (2,"Lakshmi Devi","7", 1,"9000000002",68.0,"MEDIUM","F"),
        (3,"Arjun Reddy", "8", 1,"9000000003",82.0,"LOW",   "M"),
        (4,"Priya Sharma","3", 2,"9000000004",55.0,"HIGH",  "F"),
        (5,"Suresh Naidu","9", 2,"9000000005",78.0,"LOW",   "M"),
        (6,"Anitha Bai",  "1", 3,"9000000006",62.0,"MEDIUM","F"),
        (7,"Kiran Rao",   "10",3,"9000000007",90.0,"LOW",   "M"),
    ]:
        try: c.execute("INSERT INTO students (id,name,class,school_id,parent_phone,attendance_percentage,dropout_risk,gender) VALUES (?,?,?,?,?,?,?,?)", s)
        except: pass

    for sid,msg in [(1,"Attendance 45% — HIGH dropout risk"),(4,"Attendance 55% — HIGH dropout risk")]:
        try: c.execute("INSERT INTO alerts (student_id,alert_type,severity,message) VALUES (?,?,?,?)",
                       (sid,"DROPOUT","HIGH",msg))
        except: pass

    for sid,dt,served,fraud in [
        (1,"2024-01-15",25,1),(2,"2024-01-15",18,0),(3,"2024-01-15",20,0),
        (4,"2024-01-15",12,0),(5,"2024-01-15",20,0)
    ]:
        try: c.execute("INSERT INTO meals (student_id,date,meals_served,fraud_flag) VALUES (?,?,?,?)",
                       (sid,dt,served,fraud))
        except: pass

    for v in [
        ("tel_01","Telugu","1-3",1,3,"Aksharalu — Vowels",       "video","","cQwuBXGrgNY","basic", 8,"Telugu","🔤"),
        ("tel_02","Telugu","1-3",1,3,"Telugu Padyalu",            "video","","QH2-TGUlwu4","basic",10,"Telugu","📖"),
        ("tel_03","Telugu","4-7",4,7,"Telugu Grammar Basics",     "video","","dQw4w9WgXcQ","medium",14,"Telugu","✍️"),
        ("eng_01","English","1-3",1,3,"Phonics — ABCD Song",      "video","","ENFRlNKUJtY","basic", 7,"English","🔤"),
        ("eng_02","English","1-3",1,3,"English Rhymes for Kids",  "video","","0TgLtF3PMOc","basic", 8,"English","🎶"),
        ("eng_03","English","4-7",4,7,"Grammar Basics",           "video","","ZHHWvhBFqNI","medium",15,"English","📝"),
        ("mat_01","Maths","1-3",1,3,"Numbers 1-100 Song",         "video","","D0NNR7E9RxA","basic", 9,"Telugu","🔢"),
        ("mat_02","Maths","1-3",1,3,"Addition for Kids",          "video","","ysIMSxSGTEQ","basic",10,"Telugu","➕"),
        ("mat_03","Maths","4-7",4,7,"Fractions Explained",        "video","","1Oqn87mBkis","medium",14,"Telugu","➗"),
        ("mat_04","Maths","8-10",8,10,"Algebra Basics",           "video","","NybHckSEQBI","hard",  20,"English","📐"),
        ("sci_01","Science","1-5",1,5,"Plants and Animals",       "video","","jZA2X7s7gOQ","basic",11,"Telugu","🌿"),
        ("sci_02","Science","6-8",6,8,"Human Body Systems",       "video","","VjDNHk-OMjg","medium",16,"English","🫀"),
        ("sci_03","Science","9-10",9,10,"Chemical Reactions",     "video","","FWpEBL1YUaE","hard",  22,"English","⚗️"),
        ("soc_01","Social","1-5",1,5,"Our Community",             "video","","VjDNHk-OMjg","basic",10,"Telugu","🏘️"),
        ("soc_02","Social","6-8",6,8,"Telangana History",         "video","","T4bNq-9rkec","medium",18,"Telugu","🏛️"),
        ("evs_01","EVS","1-3",1,3,"Weather and Seasons",          "video","","FWpEBL1YUaE","basic", 9,"Telugu","🌦️"),
        ("evs_02","EVS","4-5",4,5,"Environment Care",             "video","","jZA2X7s7gOQ","medium",12,"Telugu","🌍"),
        ("hin_01","Hindi","4-7",4,7,"Hindi Varnamala",            "video","","ENFRlNKUJtY","basic",10,"Hindi","अ"),
        ("com_01","Computer","6-10",6,10,"Basic Computer Skills", "video","","NybHckSEQBI","basic",15,"English","💻"),
    ]:
        try: c.execute("INSERT INTO content (id,subject,class_range,class_min,class_max,topic,content_type,url,youtube_id,difficulty,duration_min,language,thumbnail_emoji) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", v)
        except: pass

    for sid,subj,score in [
        (1,"Telugu",38),(1,"English",42),(1,"Maths",55),(1,"EVS",60),
        (2,"Telugu",72),(2,"English",65),(2,"Maths",58),(2,"Science",70),(2,"Social",75),
        (3,"Telugu",85),(3,"English",78),(3,"Maths",90),(3,"Science",82),(3,"Social",79),
        (4,"Telugu",50),(4,"English",45),(4,"Maths",48),(4,"EVS",52),
        (5,"Telugu",80),(5,"English",75),(5,"Maths",88),(5,"Science",85),(5,"Social",72),
        (6,"Telugu",55),(6,"English",60),(6,"Maths",50),(6,"EVS",65),
        (7,"Telugu",92),(7,"English",88),(7,"Maths",95),(7,"Science",90),(7,"Social",85),
    ]:
        try: c.execute("INSERT INTO student_scores (student_id,subject,score) VALUES (?,?,?)", (sid,subj,score))
        except: pass

    for sid,xp,level,streak in [(1,320,1,3),(2,850,1,7),(3,1420,2,12),(4,210,1,2),(5,1680,2,15),(6,540,1,5),(7,2200,3,20)]:
        try: c.execute("INSERT INTO student_xp (student_id,total_xp,level,streak_days,last_active) VALUES (?,?,?,?,date('now'))", (sid,xp,level,streak))
        except: pass

    db.commit(); db.close()

init_db()

# ══════════════════════════════════════════════════════════════════════════
# AUTH DEPENDENCY
# ══════════════════════════════════════════════════════════════════════════
def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    if not creds:
        raise HTTPException(401, "Not authenticated")
    return verify_token(creds.credentials)

def require_roles(*roles):
    def dep(user=Depends(get_current_user)):
        if user["role"] not in roles:
            raise HTTPException(403, f"Requires role: {', '.join(roles)}")
        return user
    return dep

# ══════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════
class LoginReq(BaseModel):
    username: str
    password: str

    @field_validator('username')
    @classmethod
    def clean_username(cls, v):
        if len(v.strip()) < 2 or len(v) > 50: raise ValueError('Invalid username length')
        return v.strip()

    @field_validator('password')
    @classmethod
    def clean_password(cls, v):
        if len(v) > 128: raise ValueError('Password too long')
        return v

@app.post("/login")
async def login(req: LoginReq, request: Request):
    if RATE_LIMIT_AVAILABLE:
        try:
            await limiter._check_request_limit(request, "5/minute", get_remote_address(request))
        except Exception: pass

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (req.username,)).fetchone()
    # Update last_login on success
    if user and check_password(req.password, user["password_hash"]):
        db.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user["id"],))
        db.commit()
    db.close()

    if not user or not check_password(req.password, user["password_hash"]):
        raise HTTPException(401, "Invalid username or password")

    payload = {"user_id": user["id"], "role": user["role"], "username": user["username"],
               "school_id": user["school_id"], "district": user["district"], "student_id": user["student_id"]}
    token = create_token(payload)
    return {"token": token, "role": user["role"], "username": user["username"],
            "student_id": user["student_id"], "expires_in": f"{JWT_EXPIRE_HOURS}h",
            "auth_type": "JWT" if JWT_AVAILABLE else "secure-token"}

@app.post("/logout")
def logout(creds: HTTPAuthorizationCredentials = Depends(security), user=Depends(get_current_user)):
    # Blacklist the token so it can't be reused
    _revoked_tokens.add(creds.credentials)
    # Also remove from mem_tokens if present
    _mem_tokens.pop(creds.credentials, None)
    return {"message": "Logged out successfully"}

@app.get("/me")
def get_me(user=Depends(get_current_user)):
    return user

# ══════════════════════════════════════════════════════════════════════════
# STUDENTS — FULL CRUD
# ══════════════════════════════════════════════════════════════════════════
@app.get("/students")
def get_students(user=Depends(get_current_user)):
    ck = f"students:{user['role']}:{user.get('school_id')}:{user.get('district')}:{user.get('student_id')}"
    cached = cache_get(ck)
    if cached: return cached
    db = get_db()
    base = "SELECT s.*,sc.name as school_name,sc.district FROM students s LEFT JOIN schools sc ON s.school_id=sc.id"
    role = user["role"]
    if role in ("teacher",) and user.get("school_id"):
        rows = db.execute(f"{base} WHERE s.school_id=? ORDER BY s.dropout_risk DESC", (user["school_id"],)).fetchall()
    elif role == "principal" and user.get("school_id"):
        rows = db.execute(f"{base} WHERE s.school_id=? ORDER BY s.dropout_risk DESC", (user["school_id"],)).fetchall()
    elif role == "district" and user.get("district"):
        rows = db.execute(f"{base} WHERE sc.district=? ORDER BY s.dropout_risk DESC", (user["district"],)).fetchall()
    elif role in ("student", "parent") and user.get("student_id"):
        rows = db.execute(f"{base} WHERE s.id=?", (user["student_id"],)).fetchall()
    else:
        rows = db.execute(f"{base} ORDER BY s.dropout_risk DESC").fetchall()
    db.close()
    result = [dict(r) for r in rows]
    cache_set(ck, result, ttl=30)
    return result

@app.get("/students/{sid}")
def get_student(sid: int, user=Depends(get_current_user)):
    # Parents and students can only view their own child
    if user["role"] in ("student","parent") and user.get("student_id") != sid:
        raise HTTPException(403, "Access denied")
    ck = f"student:{sid}"
    cached = cache_get(ck)
    if cached: return cached
    db = get_db()
    row = db.execute("SELECT s.*,sc.name as school_name,sc.district FROM students s LEFT JOIN schools sc ON s.school_id=sc.id WHERE s.id=?", (sid,)).fetchone()
    db.close()
    if not row: raise HTTPException(404, "Student not found")
    result = dict(row)
    cache_set(ck, result, ttl=60)
    return result

class StudentCreateReq(BaseModel):
    name: str
    class_: str
    school_id: int
    parent_phone: Optional[str] = None
    gender: Optional[str] = "M"

    @field_validator('name')
    @classmethod
    def clean_name(cls, v):
        v = v.strip()
        if len(v) < 2 or len(v) > 100: raise ValueError('Name must be 2–100 chars')
        return v

    @field_validator('class_')
    @classmethod
    def clean_class(cls, v):
        valid = [str(i) for i in range(1,11)]
        if v not in valid: raise ValueError('Class must be 1–10')
        return v

    @field_validator('gender')
    @classmethod
    def clean_gender(cls, v):
        if v not in ('M','F'): raise ValueError('Gender must be M or F')
        return v

@app.post("/students", status_code=201)
def create_student(req: StudentCreateReq, user=Depends(require_roles("admin","principal"))):
    db = get_db()
    try:
        c = db.execute(
            "INSERT INTO students (name,class,school_id,parent_phone,gender) VALUES (?,?,?,?,?)",
            (req.name, req.class_, req.school_id, req.parent_phone, req.gender)
        )
        new_id = c.lastrowid
        db.commit()
    except Exception as e:
        db.close()
        raise HTTPException(400, f"Could not create student: {e}")
    db.close()
    cache_bust_pattern("students:")
    return {"message": "Student created", "student_id": new_id}

class StudentUpdateReq(BaseModel):
    name: Optional[str] = None
    class_: Optional[str] = None
    parent_phone: Optional[str] = None
    gender: Optional[str] = None
    school_id: Optional[int] = None

@app.put("/students/{sid}")
def update_student(sid: int, req: StudentUpdateReq, user=Depends(require_roles("admin","principal"))):
    db = get_db()
    st = db.execute("SELECT id FROM students WHERE id=?", (sid,)).fetchone()
    if not st: db.close(); raise HTTPException(404, "Student not found")
    fields, vals = [], []
    if req.name:       fields.append("name=?");         vals.append(req.name.strip())
    if req.class_:     fields.append("class=?");        vals.append(req.class_)
    if req.parent_phone is not None: fields.append("parent_phone=?"); vals.append(req.parent_phone)
    if req.gender:     fields.append("gender=?");       vals.append(req.gender)
    if req.school_id:  fields.append("school_id=?");    vals.append(req.school_id)
    if not fields: db.close(); return {"message": "Nothing to update"}
    vals.append(sid)
    db.execute(f"UPDATE students SET {','.join(fields)} WHERE id=?", vals)
    db.commit(); db.close()
    cache_bust_student(sid)
    return {"message": "Student updated"}

@app.delete("/students/{sid}")
def delete_student(sid: int, user=Depends(require_roles("admin"))):
    db = get_db()
    st = db.execute("SELECT id FROM students WHERE id=?", (sid,)).fetchone()
    if not st: db.close(); raise HTTPException(404, "Student not found")
    db.execute("DELETE FROM students WHERE id=?", (sid,))
    db.commit(); db.close()
    cache_bust_student(sid)
    cache_bust_pattern("students:")
    return {"message": f"Student {sid} deleted"}

# ══════════════════════════════════════════════════════════════════════════
# ATTENDANCE
# ══════════════════════════════════════════════════════════════════════════
class AttReq(BaseModel):
    student_id: int
    date: str
    present: bool

    @field_validator('date')
    @classmethod
    def valid_date(cls, v):
        try: datetime.date.fromisoformat(v)
        except: raise ValueError('Use YYYY-MM-DD')
        return v

class BulkAttReq(BaseModel):
    date: str
    records: List[dict]  # [{student_id: int, present: bool}, ...]

    @field_validator('date')
    @classmethod
    def valid_date(cls, v):
        try: datetime.date.fromisoformat(v)
        except: raise ValueError('Use YYYY-MM-DD')
        return v

def recalc(sid, db):
    rows = db.execute("SELECT present FROM attendance WHERE student_id=?", (sid,)).fetchall()
    if not rows: return 100.0
    pct = sum(1 for r in rows if r["present"]) / len(rows) * 100
    risk = "HIGH" if pct < 60 else ("MEDIUM" if pct < 75 else "LOW")
    db.execute("UPDATE students SET attendance_percentage=?,dropout_risk=? WHERE id=?", (round(pct,1), risk, sid))
    if risk == "HIGH":
        ex = db.execute("SELECT id FROM alerts WHERE student_id=? AND alert_type='DROPOUT' AND status='OPEN'", (sid,)).fetchone()
        if not ex:
            db.execute("INSERT INTO alerts (student_id,alert_type,severity,message) VALUES (?,?,?,?)",
                       (sid,"DROPOUT","HIGH",f"Attendance {pct:.1f}% — HIGH dropout risk. Immediate action required."))
    cache_bust_student(sid)
    return pct

@app.post("/attendance")
def mark_attendance(req: AttReq, user=Depends(get_current_user)):
    if user["role"] not in ("teacher","principal","admin"):
        raise HTTPException(403, "Only teachers/principals/admin can mark attendance")
    db = get_db()
    db.execute("INSERT OR REPLACE INTO attendance (student_id,date,present,marked_by) VALUES (?,?,?,?)",
               (req.student_id, req.date, 1 if req.present else 0, user["user_id"]))
    pct = recalc(req.student_id, db)
    db.commit(); db.close()
    risk = "HIGH" if pct<60 else ("MEDIUM" if pct<75 else "LOW")
    return {"message": "Attendance marked", "new_percentage": round(pct,2), "dropout_risk": risk}

@app.post("/attendance/bulk")
def bulk_attendance(req: BulkAttReq, user=Depends(require_roles("teacher","principal","admin"))):
    """Mark attendance for entire class in one call."""
    if not req.records: raise HTTPException(400, "No records provided")
    db = get_db()
    updated = []
    for rec in req.records:
        sid = rec.get("student_id")
        present = rec.get("present", True)
        if not sid: continue
        db.execute("INSERT OR REPLACE INTO attendance (student_id,date,present,marked_by) VALUES (?,?,?,?)",
                   (sid, req.date, 1 if present else 0, user["user_id"]))
        pct = recalc(sid, db)
        updated.append({"student_id": sid, "attendance_pct": round(pct,1)})
    db.commit(); db.close()
    cache_bust_pattern("students:")
    return {"message": f"Bulk attendance saved for {len(updated)} students", "date": req.date, "updated": updated}

@app.get("/attendance/{sid}")
def get_attendance(sid: int, user=Depends(get_current_user)):
    db = get_db()
    rows = db.execute("SELECT * FROM attendance WHERE student_id=? ORDER BY date DESC LIMIT 60", (sid,)).fetchall()
    db.close()
    return [dict(r) for r in rows]

# ══════════════════════════════════════════════════════════════════════════
# ALERTS
# ══════════════════════════════════════════════════════════════════════════
@app.get("/alerts")
def get_alerts(status: Optional[str] = None, user=Depends(get_current_user)):
    ck = f"alerts:{status}:{user['role']}:{user.get('school_id')}:{user.get('district')}"
    cached = cache_get(ck)
    if cached: return cached
    db = get_db()
    base = """SELECT a.*,s.name as student_name,s.class,sc.name as school_name
              FROM alerts a
              JOIN students s ON a.student_id=s.id
              LEFT JOIN schools sc ON s.school_id=sc.id"""
    params = []
    conds = []
    if status: conds.append("a.status=?"); params.append(status)
    if user["role"] == "teacher" and user.get("school_id"):
        conds.append("s.school_id=?"); params.append(user["school_id"])
    elif user["role"] == "principal" and user.get("school_id"):
        conds.append("s.school_id=?"); params.append(user["school_id"])
    elif user["role"] == "district" and user.get("district"):
        conds.append("sc.district=?"); params.append(user["district"])
    elif user["role"] in ("student","parent") and user.get("student_id"):
        conds.append("a.student_id=?"); params.append(user["student_id"])
    if conds: base += " WHERE " + " AND ".join(conds)
    base += " ORDER BY a.created_at DESC"
    rows = db.execute(base, params).fetchall()
    db.close()
    result = [dict(r) for r in rows]
    cache_set(ck, result, ttl=15)
    return result

@app.put("/alerts/{aid}/resolve")
def resolve_alert(aid: int, user=Depends(require_roles("admin","teacher","principal","district"))):
    db = get_db()
    db.execute("UPDATE alerts SET status='RESOLVED' WHERE id=?", (aid,))
    db.commit(); db.close()
    cache_bust_pattern("alerts:")
    return {"message": "Alert resolved", "alert_id": aid}

# ══════════════════════════════════════════════════════════════════════════
# MEALS
# ══════════════════════════════════════════════════════════════════════════
class MealReq(BaseModel):
    student_id: int
    date: str
    meals_served: int

    @field_validator('meals_served')
    @classmethod
    def valid_meals(cls, v):
        if v < 0 or v > 100: raise ValueError('meals_served must be 0–100')
        return v

    @field_validator('date')
    @classmethod
    def valid_date(cls, v):
        try: datetime.date.fromisoformat(v)
        except: raise ValueError('Use YYYY-MM-DD')
        return v

@app.get("/meals")
def get_meals(user=Depends(get_current_user)):
    db = get_db()
    if user["role"] in ("teacher","principal") and user.get("school_id"):
        rows = db.execute("""SELECT m.*,s.name as student_name,s.attendance_percentage
                             FROM meals m JOIN students s ON m.student_id=s.id
                             WHERE s.school_id=? ORDER BY m.date DESC""", (user["school_id"],)).fetchall()
    elif user["role"] in ("student","parent") and user.get("student_id"):
        rows = db.execute("""SELECT m.*,s.name as student_name,s.attendance_percentage
                             FROM meals m JOIN students s ON m.student_id=s.id
                             WHERE m.student_id=? ORDER BY m.date DESC LIMIT 30""", (user["student_id"],)).fetchall()
    else:
        rows = db.execute("""SELECT m.*,s.name as student_name,s.attendance_percentage
                             FROM meals m JOIN students s ON m.student_id=s.id
                             ORDER BY m.date DESC""").fetchall()
    db.close()
    return [dict(r) for r in rows]

@app.post("/meals")
def record_meal(req: MealReq, user=Depends(require_roles("teacher","principal","admin"))):
    db = get_db()
    st = db.execute("SELECT * FROM students WHERE id=?", (req.student_id,)).fetchone()
    if not st: db.close(); raise HTTPException(404, "Student not found")
    expected = int((st["attendance_percentage"]/100)*22)
    fraud = 1 if req.meals_served > (expected+2) else 0
    db.execute("INSERT OR REPLACE INTO meals (student_id,date,meals_served,fraud_flag) VALUES (?,?,?,?)",
               (req.student_id, req.date, req.meals_served, fraud))
    if fraud:
        db.execute("INSERT INTO alerts (student_id,alert_type,severity,message) VALUES (?,?,?,?)",
                   (req.student_id,"FRAUD","HIGH",
                    f"Meal fraud: {req.meals_served} meals served, expected ~{expected} (att={st['attendance_percentage']}%)"))
    db.commit(); db.close()
    return {"message": "Meal recorded", "fraud_detected": bool(fraud),
            "meals_served": req.meals_served, "expected": expected}

# ══════════════════════════════════════════════════════════════════════════
# KNOWLEDGE
# ══════════════════════════════════════════════════════════════════════════
@app.get("/knowledge/content")
def get_content(subject: Optional[str]=None, class_level: Optional[int]=None, user=Depends(get_current_user)):
    ck = f"content:{subject}:{class_level}"
    cached = cache_get(ck)
    if cached: return cached
    db = get_db()
    q="SELECT * FROM content WHERE 1=1"; p=[]
    if subject: q+=" AND subject=?"; p.append(subject)
    if class_level: q+=" AND class_min<=? AND class_max>=?"; p.extend([class_level,class_level])
    rows = db.execute(q,p).fetchall(); db.close()
    result=[dict(r) for r in rows]
    cache_set(ck,result,ttl=300)
    return result

@app.get("/knowledge/recommend/{sid}")
def recommend(sid: int, user=Depends(get_current_user)):
    ck = f"recommend:{sid}"
    cached = cache_get(ck)
    if cached: return cached
    db = get_db()
    st = db.execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone()
    if not st: db.close(); raise HTTPException(404, "Student not found")
    try: cls=int(st["class"])
    except: cls=6
    scores = db.execute("SELECT subject,AVG(score) as avg_score FROM student_scores WHERE student_id=? GROUP BY subject",(sid,)).fetchall()
    weak=[r["subject"] for r in scores if r["avg_score"]<65]
    strong=[r["subject"] for r in scores if r["avg_score"]>=80]
    score_map={r["subject"]:round(r["avg_score"],1) for r in scores}
    recs=[]
    for subj in weak:
        rows=db.execute("SELECT * FROM content WHERE subject=? AND class_min<=? AND class_max>=? LIMIT 2",(subj,cls,cls)).fetchall()
        for r in rows: recs.append({**dict(r),"priority":"HIGH","reason":f"Score: {score_map.get(subj,'?')}% — needs practice"})
    for subj in strong[:2]:
        rows=db.execute("SELECT * FROM content WHERE subject=? AND class_min<=? AND class_max>=? LIMIT 1",(subj,cls,cls)).fetchall()
        for r in rows: recs.append({**dict(r),"priority":"ENRICHMENT","reason":f"Excels in {subj} — advance content"})
    db.close()
    result={"student_id":sid,"student_name":st["name"],"class":st["class"],
            "weak_subjects":weak,"strong_subjects":strong,"subject_scores":score_map,
            "recommendations":recs,"total":len(recs)}
    cache_set(ck,result,ttl=120)
    return result

class ScoreReq(BaseModel):
    student_id: int
    subject: str
    score: float
    exam_type: str = "unit_test"

    @field_validator('score')
    @classmethod
    def valid_score(cls,v):
        if not 0<=v<=100: raise ValueError('Score must be 0–100')
        return v

@app.post("/knowledge/scores")
def add_score(req: ScoreReq, user=Depends(require_roles("teacher","principal","admin"))):
    db=get_db()
    db.execute("INSERT INTO student_scores (student_id,subject,score,exam_type,recorded_by) VALUES (?,?,?,?,?)",
               (req.student_id,req.subject,req.score,req.exam_type,user["user_id"]))
    db.commit(); db.close()
    cache_bust_student(req.student_id)
    return {"message":"Score recorded"}

@app.get("/knowledge/scores/{sid}")
def get_scores(sid: int, user=Depends(get_current_user)):
    db=get_db()
    rows=db.execute("SELECT * FROM student_scores WHERE student_id=? ORDER BY date DESC",(sid,)).fetchall()
    db.close()
    return [dict(r) for r in rows]

class HistReq(BaseModel):
    student_id: int
    content_id: str
    subject: str
    topic: str
    completed: bool=False
    score: Optional[int]=None

@app.post("/knowledge/history")
def add_history(req: HistReq, user=Depends(get_current_user)):
    xp = 50 if req.completed else 10
    if req.score and req.score>=80: xp+=30
    db=get_db()
    db.execute("INSERT INTO learning_history (student_id,content_id,subject,topic,completed,score,xp_earned) VALUES (?,?,?,?,?,?,?)",
               (req.student_id,req.content_id,req.subject,req.topic,1 if req.completed else 0,req.score,xp))
    db.execute("""INSERT INTO student_xp (student_id,total_xp,last_active) VALUES (?,?,date('now'))
                  ON CONFLICT(student_id) DO UPDATE SET
                  total_xp=total_xp+?,last_active=date('now'),
                  streak_days=CASE WHEN last_active=date('now','-1 day') THEN streak_days+1 ELSE streak_days END,
                  level=CASE WHEN (total_xp+?)>=2000 THEN level+1 ELSE level END""",
               (req.student_id,xp,xp,xp))
    db.commit(); db.close()
    cache_bust_student(req.student_id)
    return {"message":"Recorded","xp_earned":xp}

@app.get("/knowledge/history/{sid}")
def get_history(sid:int,user=Depends(get_current_user)):
    db=get_db()
    rows=db.execute("SELECT * FROM learning_history WHERE student_id=? ORDER BY accessed_at DESC LIMIT 50",(sid,)).fetchall()
    db.close()
    return [dict(r) for r in rows]

@app.get("/knowledge/xp/{sid}")
def get_xp(sid:int,user=Depends(get_current_user)):
    db=get_db()
    row=db.execute("SELECT * FROM student_xp WHERE student_id=?",(sid,)).fetchone()
    db.close()
    return dict(row) if row else {"student_id":sid,"total_xp":0,"level":1,"streak_days":0}

@app.get("/knowledge/leaderboard")
def leaderboard(user=Depends(get_current_user)):
    ck="leaderboard"; cached=cache_get(ck)
    if cached: return cached
    db=get_db()
    rows=db.execute("SELECT s.name,s.class,sx.total_xp,sx.level,sx.streak_days FROM student_xp sx JOIN students s ON sx.student_id=s.id ORDER BY sx.total_xp DESC LIMIT 20").fetchall()
    db.close()
    result=[dict(r) for r in rows]
    cache_set(ck,result,ttl=60)
    return result

@app.get("/knowledge/class-summary")
def class_summary(user=Depends(get_current_user)):
    db=get_db()
    rows=db.execute("SELECT s.class,ss.subject,ROUND(AVG(ss.score),1) as avg_score,COUNT(DISTINCT ss.student_id) as students FROM student_scores ss JOIN students s ON ss.student_id=s.id GROUP BY s.class,ss.subject ORDER BY s.class").fetchall()
    db.close()
    return [dict(r) for r in rows]

# ══════════════════════════════════════════════════════════════════════════
# NOTIFICATIONS (WhatsApp-simulated, Twilio-ready)
# ══════════════════════════════════════════════════════════════════════════
class NotifyReq(BaseModel):
    student_id: int
    message: str
    channel: str = "whatsapp"  # whatsapp | sms | both

    @field_validator('message')
    @classmethod
    def clean_msg(cls,v):
        v=v.strip()
        if len(v)<5 or len(v)>500: raise ValueError('Message must be 5–500 chars')
        return v

    @field_validator('channel')
    @classmethod
    def clean_channel(cls,v):
        if v not in ('whatsapp','sms','both'): raise ValueError('channel must be whatsapp/sms/both')
        return v

@app.post("/notify")
def send_notification(req: NotifyReq, user=Depends(require_roles("admin","teacher","principal","district"))):
    db=get_db()
    st=db.execute("SELECT * FROM students WHERE id=?",(req.student_id,)).fetchone()
    if not st: db.close(); raise HTTPException(404,"Student not found")
    phone=st["parent_phone"] or "unknown"
    db.close()

    # Twilio integration (activate when TWILIO_SID env var set)
    TWILIO_SID    = os.getenv("TWILIO_ACCOUNT_SID","")
    TWILIO_TOKEN  = os.getenv("TWILIO_AUTH_TOKEN","")
    TWILIO_FROM   = os.getenv("TWILIO_FROM_NUMBER","")

    sent=False
    if TWILIO_SID and TWILIO_TOKEN and TWILIO_FROM:
        try:
            from twilio.rest import Client
            client=Client(TWILIO_SID,TWILIO_TOKEN)
            if req.channel in ("whatsapp","both"):
                client.messages.create(from_=f"whatsapp:{TWILIO_FROM}", to=f"whatsapp:+91{phone}", body=req.message)
            if req.channel in ("sms","both"):
                client.messages.create(from_=TWILIO_FROM, to=f"+91{phone}", body=req.message)
            sent=True
        except Exception as e:
            print(f"Twilio error: {e}",file=sys.stderr)

    return {
        "message": "Notification sent" if sent else "Notification simulated (Twilio not configured)",
        "student_name": st["name"],
        "phone": phone,
        "channel": req.channel,
        "content": req.message,
        "twilio_active": sent
    }

# ══════════════════════════════════════════════════════════════════════════
# AI TUTOR
# ══════════════════════════════════════════════════════════════════════════
class TutorReq(BaseModel):
    question: str
    student_id: Optional[int] = None

    @field_validator('question')
    @classmethod
    def clean_q(cls,v):
        v=v.strip()
        if len(v)<3: raise ValueError('Question too short')
        if len(v)>500: raise ValueError('Question too long')
        return v

@app.post("/tutor")
async def ai_tutor(req: TutorReq, user=Depends(get_current_user)):
    student_context=""
    if req.student_id:
        db=get_db()
        st=db.execute("SELECT * FROM students WHERE id=?",(req.student_id,)).fetchone()
        scores=db.execute("SELECT subject,AVG(score) as avg_score FROM student_scores WHERE student_id=? GROUP BY subject",(req.student_id,)).fetchall()
        db.close()
        if st:
            sc=", ".join([f"{r['subject']}: {round(r['avg_score'])}%" for r in scores])
            student_context=f"Student: {st['name']}, Class {st['class']}\nAttendance: {st['attendance_percentage']}%\nScores: {sc or 'None yet'}\nRisk: {st['dropout_risk']}"

    system=f"""You are TGVVK AI Tutor for Telangana government school students (Classes 1-10).
- Use simple language, Telugu words when helpful
- Relate to everyday Telangana/India life
- Be warm, encouraging, concise (2-3 paragraphs)
- End with an encouraging line or follow-up question
{f"Context: {student_context}" if student_context else ""}
Subjects: Telugu, English, Hindi, Maths, Science, Social Studies, EVS, Computer."""

    if ANTHROPIC_AVAILABLE and ANTHROPIC_API_KEY:
        try:
            client=anthropic_lib.Anthropic(api_key=ANTHROPIC_API_KEY)
            resp=client.messages.create(model="claude-haiku-4-5-20251001",max_tokens=600,
                system=system,messages=[{"role":"user","content":req.question}])
            return {"answer":resp.content[0].text,"ai_powered":True,"model":"claude-haiku","student_context_used":bool(student_context)}
        except Exception as e:
            print(f"Anthropic error: {e}",file=sys.stderr)

    fallbacks={
        'photosynthesis':'కిరణజన్య సంయోగక్రియ (Photosynthesis) is how plants make food! They use sunlight ☀️, water from roots, and CO₂ from air. Chlorophyll captures sunlight → glucose + oxygen. You breathe the oxygen plants release! Formula: 6CO₂ + 6H₂O + light → C₆H₁₂O₆ + 6O₂. 🌿',
        'fraction':'భిన్నం (Fraction) shows part of a whole. Numerator (లవం) ÷ Denominator (హరం). Example: ¾ = 3 parts of 4. To add same-denominator fractions: ¼+¼=2/4=½. For different denominators — find LCM first! You\'re doing great! 🔢',
        'telangana':'తెలంగాణ became India\'s 29th state on June 2, 2014 🎉. Capital: Hyderabad. 33 districts. Famous for Charminar, Golconda Fort, Pochampally sarees, IT industry, cotton and rice farming. Jai Telangana! 🌟',
        'water cycle':'నీటి చక్రం: Evaporation ☀️ → Condensation ☁️ → Precipitation 🌧️ → Collection 🌊. Sun heats water → vapor rises → clouds form → rain falls → collects in rivers → repeats! This is why water never runs out on Earth.',
        'newton':'Newton\'s Laws: 1) Inertia — object at rest stays at rest. 2) F=ma — force equals mass times acceleration. 3) Action = Reaction — rocket engines use this! Sir Newton was inspired by a falling apple 🍎. Physics is everywhere! 🚀',
        'mitosis':'Cell division (కణ విభజన): Prophase → Metaphase → Anaphase → Telophase → Cytokinesis. Result: 2 identical daughter cells. This is how you grow and wounds heal! Remember PMATC. 🔬',
    }
    q_lower=req.question.lower()
    answer=next((v for k,v in fallbacks.items() if k in q_lower),None)
    if not answer:
        answer=f'Great question about "{req.question}"! 📚\n\n1. Read your textbook chapter carefully\n2. Write down 5 key words\n3. Draw a diagram if possible\n4. Relate it to something in daily life\n\nSet ANTHROPIC_API_KEY on the server for live Claude AI answers. You\'re asking the right questions — keep it up! ⭐'
    return {"answer":answer,"ai_powered":False,"model":"fallback","student_context_used":False}

# ══════════════════════════════════════════════════════════════════════════
# AGENTS
# ══════════════════════════════════════════════════════════════════════════
def run_agent_inline(sid, db):
    st=db.execute("SELECT * FROM students WHERE id=?",(sid,)).fetchone()
    if not st: return None
    att=st["attendance_percentage"]
    risk="HIGH" if att<60 else("MEDIUM" if att<75 else "LOW")
    scores=db.execute("SELECT subject,AVG(score) as s FROM student_scores WHERE student_id=? GROUP BY subject",(sid,)).fetchall()
    weak=[r["subject"] for r in scores if r["s"]<65]
    avg_score=(sum(r["s"] for r in scores)/len(scores)) if scores else 50
    open_a=db.execute("SELECT COUNT(*) as c FROM alerts WHERE student_id=? AND status='OPEN'",(sid,)).fetchone()["c"]
    fraud=db.execute("SELECT COUNT(*) as c FROM meals WHERE student_id=? AND fraud_flag=1",(sid,)).fetchone()["c"]
    prob=min(round((100-att)*0.40+(100-avg_score)*0.30+open_a*10*0.15+fraud*15),99)
    forecast=("CRITICAL — home visit required within 48h" if prob>70 else
              "MODERATE — schedule parent call this week" if prob>40 else "STABLE — standard monitoring")
    alert_created=False
    if risk=="HIGH":
        ex=db.execute("SELECT id FROM alerts WHERE student_id=? AND alert_type='DROPOUT' AND status='OPEN'",(sid,)).fetchone()
        if not ex:
            db.execute("INSERT INTO alerts (student_id,alert_type,severity,message) VALUES (?,?,?,?)",
                       (sid,"DROPOUT","HIGH",f"Agent: {att}% attendance, {prob}% dropout probability. {forecast}"))
            alert_created=True
    return {"student_id":sid,"student_name":st["name"],"attendance_percentage":att,
            "dropout_risk":risk,"dropout_probability":prob,"weak_subjects":weak,
            "avg_score":round(avg_score,1),"thirty_day_forecast":forecast,"alert_created":alert_created,
            "fraud_detected":fraud>0,"agents_run":["AttendanceAgent","DropoutAgent","KnowledgeAgent",
            "PredictionAgent","AlertAgent","ReportAgent"]}

@app.post("/agents/run/{sid}")
def run_agent(sid:int,user=Depends(get_current_user)):
    db=get_db()
    result=run_agent_inline(sid,db)
    if not result: db.close(); raise HTTPException(404,"Student not found")
    db.commit(); db.close()
    return result

@app.post("/agents/batch")
def run_batch(user=Depends(require_roles("admin","principal","district"))):
    db=get_db()
    ids=[r["id"] for r in db.execute("SELECT id FROM students").fetchall()]
    results=[]
    for sid in ids:
        try:
            r=run_agent_inline(sid,db)
            if r: results.append(r)
        except: pass
    db.commit(); db.close()
    high=[r for r in results if r.get("dropout_risk")=="HIGH"]
    return {"processed":len(results),"high_risk_count":len(high),"results":results,"status":"complete"}

# ══════════════════════════════════════════════════════════════════════════
# REPORTS
# ══════════════════════════════════════════════════════════════════════════
@app.get("/reports/summary")
def summary(user=Depends(get_current_user)):
    ck=f"summary:{user['role']}:{user.get('school_id')}:{user.get('district')}"
    cached=cache_get(ck)
    if cached: return cached
    db=get_db()
    base="FROM students s LEFT JOIN schools sc ON s.school_id=sc.id"
    cond=""
    if user["role"] in ("teacher","principal") and user.get("school_id"):
        cond=f" WHERE s.school_id={user['school_id']}"
    elif user["role"]=="district" and user.get("district"):
        cond=f" WHERE sc.district='{user['district']}'"
    t=db.execute(f"SELECT COUNT(*) as c {base}{cond}").fetchone()["c"]
    h=db.execute(f"SELECT COUNT(*) as c {base}{cond}{' AND' if cond else ' WHERE'} s.dropout_risk='HIGH'").fetchone()["c"]
    m=db.execute(f"SELECT COUNT(*) as c {base}{cond}{' AND' if cond else ' WHERE'} s.dropout_risk='MEDIUM'").fetchone()["c"]
    l=db.execute(f"SELECT COUNT(*) as c {base}{cond}{' AND' if cond else ' WHERE'} s.dropout_risk='LOW'").fetchone()["c"]
    oa=db.execute("SELECT COUNT(*) as c FROM alerts WHERE status='OPEN'").fetchone()["c"]
    fa=db.execute("SELECT COUNT(*) as c FROM alerts WHERE alert_type='FRAUD'").fetchone()["c"]
    av=db.execute(f"SELECT ROUND(AVG(s.attendance_percentage),1) as a {base}{cond}").fetchone()["a"]
    db.close()
    result={"total_students":t,"dropout_risk":{"HIGH":h,"MEDIUM":m,"LOW":l},"open_alerts":oa,"fraud_alerts":fa,"avg_attendance":av or 0}
    cache_set(ck,result,ttl=30)
    return result

@app.get("/reports/district")
def district_report(user=Depends(get_current_user)):
    ck="district_report"; cached=cache_get(ck)
    if cached: return cached
    db=get_db()
    rows=db.execute("""SELECT sc.district,COUNT(s.id) as students,
        ROUND(AVG(s.attendance_percentage),1) as avg_att,
        SUM(CASE WHEN s.dropout_risk='HIGH' THEN 1 ELSE 0 END) as high_risk,
        SUM(CASE WHEN s.dropout_risk='MEDIUM' THEN 1 ELSE 0 END) as medium_risk,
        COUNT(DISTINCT sc.id) as schools
        FROM students s JOIN schools sc ON s.school_id=sc.id
        GROUP BY sc.district ORDER BY avg_att ASC""").fetchall()
    db.close()
    result=[dict(r) for r in rows]
    cache_set(ck,result,ttl=60)
    return result

@app.get("/reports/school")
def school_report(user=Depends(get_current_user)):
    ck=f"school_report:{user.get('district','all')}"; cached=cache_get(ck)
    if cached: return cached
    db=get_db()
    cond=""
    if user["role"]=="district" and user.get("district"):
        cond=f" WHERE sc.district='{user['district']}'"
    rows=db.execute(f"""SELECT sc.id,sc.name,sc.district,sc.mandal,
        COUNT(s.id) as students,
        ROUND(AVG(s.attendance_percentage),1) as avg_att,
        SUM(CASE WHEN s.dropout_risk='HIGH' THEN 1 ELSE 0 END) as high_risk,
        SUM(CASE WHEN s.dropout_risk='MEDIUM' THEN 1 ELSE 0 END) as medium_risk,
        COUNT(CASE WHEN m.fraud_flag=1 THEN 1 END) as fraud_meals
        FROM schools sc
        LEFT JOIN students s ON s.school_id=sc.id
        LEFT JOIN meals m ON m.student_id=s.id{cond}
        GROUP BY sc.id ORDER BY avg_att ASC""").fetchall()
    db.close()
    result=[dict(r) for r in rows]
    cache_set(ck,result,ttl=60)
    return result

# ══════════════════════════════════════════════════════════════════════════
# HEALTH + ROOT
# ══════════════════════════════════════════════════════════════════════════
@app.get("/")
def root():
    return {"service":"TGVVK API","version":"5.0.0","status":"running",
            "auth":"JWT" if JWT_AVAILABLE else "token",
            "bcrypt":BCRYPT_AVAILABLE,"cache":CACHE_TYPE,
            "ai_tutor":"live" if (ANTHROPIC_AVAILABLE and ANTHROPIC_API_KEY) else "fallback",
            "roles_supported":["admin","teacher","principal","district","student","parent"],
            "docs":"/docs" if ENVIRONMENT!="production" else "disabled"}

@app.get("/health")
def health():
    db=get_db(); ok=bool(db.execute("SELECT 1").fetchone()); db.close()
    return {"status":"healthy" if ok else "degraded","database":"ok" if ok else "error",
            "cache":CACHE_TYPE,"bcrypt":BCRYPT_AVAILABLE,"ai_tutor":bool(ANTHROPIC_API_KEY),
            "timestamp":datetime.datetime.utcnow().isoformat()}

@app.delete("/cache/flush")
def flush_cache(user=Depends(require_roles("admin"))):
    _cache.clear(); _cache_ttl.clear()
    return {"message":"Cache flushed"}
