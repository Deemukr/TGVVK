-- ═══════════════════════════════════════════════════════════════
-- TGVVK Database Schema v4.0
-- Telangana Vidya Vikasa Kranthi
-- ═══════════════════════════════════════════════════════════════
-- Run this file to create a clean database from scratch:
--   sqlite3 tgvvk.db < schema.sql
--
-- For PostgreSQL (Supabase/Render Postgres), this file is
-- compatible with minor edits noted below.
-- ═══════════════════════════════════════════════════════════════

-- Performance settings (SQLite only — remove for PostgreSQL)
PRAGMA journal_mode = WAL;
PRAGMA cache_size   = 10000;
PRAGMA synchronous  = NORMAL;
PRAGMA foreign_keys = ON;

-- ── 1. USERS ─────────────────────────────────────────────────
-- Stores all login accounts across all roles.
-- password_hash: bcrypt hash (never plain text)
-- role: admin | teacher | district | principal | student
-- school_id: links teacher/principal to their school
-- district: links district officer to their district
-- student_id: links student login to students table

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,          -- bcrypt, 12 rounds
    role          TEXT    NOT NULL CHECK (role IN ('admin','teacher','district','principal','student')),
    school_id     INTEGER REFERENCES schools(id) ON DELETE SET NULL,
    district      TEXT,
    student_id    INTEGER REFERENCES students(id) ON DELETE SET NULL,
    created_at    TEXT    DEFAULT (datetime('now')),
    last_login    TEXT
);

-- ── 2. SCHOOLS ───────────────────────────────────────────────
-- Zilla Parishad High Schools (ZPHS) and other govt schools.
-- lat/lng: for map view in future releases

CREATE TABLE IF NOT EXISTS schools (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT    NOT NULL,
    district  TEXT    NOT NULL,
    mandal    TEXT,
    lat       REAL,
    lng       REAL,
    created_at TEXT   DEFAULT (datetime('now'))
);

-- ── 3. STUDENTS ──────────────────────────────────────────────
-- Core student record.
-- attendance_percentage: auto-updated by /attendance endpoint
-- dropout_risk: auto-calculated (HIGH <60%, MEDIUM 60-75%, LOW >75%)

CREATE TABLE IF NOT EXISTS students (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    name                   TEXT    NOT NULL,
    class                  TEXT    NOT NULL,              -- '1' through '10'
    school_id              INTEGER REFERENCES schools(id) ON DELETE SET NULL,
    parent_phone           TEXT,
    attendance_percentage  REAL    DEFAULT 100.0,
    dropout_risk           TEXT    DEFAULT 'LOW' CHECK (dropout_risk IN ('HIGH','MEDIUM','LOW')),
    created_at             TEXT    DEFAULT (datetime('now'))
);

-- ── 4. ATTENDANCE ─────────────────────────────────────────────
-- One row per student per date.
-- UNIQUE constraint prevents duplicate entries for same day.
-- present: 1=present, 0=absent

CREATE TABLE IF NOT EXISTS attendance (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    date        TEXT    NOT NULL,                         -- 'YYYY-MM-DD'
    present     INTEGER DEFAULT 1 CHECK (present IN (0,1)),
    marked_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  TEXT    DEFAULT (datetime('now')),
    UNIQUE (student_id, date)
);

-- ── 5. ALERTS ────────────────────────────────────────────────
-- System-generated alerts for dropout risk and meal fraud.
-- alert_type: DROPOUT | FRAUD
-- severity:   HIGH | MEDIUM | LOW
-- status:     OPEN | RESOLVED

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    alert_type  TEXT    NOT NULL CHECK (alert_type IN ('DROPOUT','FRAUD')),
    severity    TEXT    NOT NULL CHECK (severity IN ('HIGH','MEDIUM','LOW')),
    message     TEXT,
    status      TEXT    DEFAULT 'OPEN' CHECK (status IN ('OPEN','RESOLVED')),
    resolved_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at  TEXT    DEFAULT (datetime('now')),
    resolved_at TEXT
);

-- ── 6. MEALS ─────────────────────────────────────────────────
-- Mid-day meal records per student per date.
-- fraud_flag: set to 1 when meals_served > expected (based on attendance %)
-- expected formula: (attendance_pct / 100) * 22 working days

CREATE TABLE IF NOT EXISTS meals (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id    INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    date          TEXT    NOT NULL,                       -- 'YYYY-MM-DD'
    meals_served  INTEGER DEFAULT 0 CHECK (meals_served >= 0 AND meals_served <= 100),
    fraud_flag    INTEGER DEFAULT 0 CHECK (fraud_flag IN (0,1)),
    recorded_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at    TEXT    DEFAULT (datetime('now')),
    UNIQUE (student_id, date)
);

-- ── 7. CONTENT ───────────────────────────────────────────────
-- Video lesson library.
-- class_min / class_max: which classes this video is appropriate for
-- youtube_id: embed ID for iframe player
-- difficulty: basic | medium | hard

CREATE TABLE IF NOT EXISTS content (
    id              TEXT    PRIMARY KEY,                  -- e.g. 'tel_01'
    subject         TEXT    NOT NULL,
    class_range     TEXT,                                 -- e.g. '1-3' (display only)
    class_min       INTEGER,
    class_max       INTEGER,
    topic           TEXT    NOT NULL,
    content_type    TEXT    DEFAULT 'video',
    url             TEXT,
    youtube_id      TEXT,
    difficulty      TEXT    DEFAULT 'medium' CHECK (difficulty IN ('basic','medium','hard')),
    duration_min    INTEGER DEFAULT 10,
    language        TEXT    DEFAULT 'Telugu',
    thumbnail_emoji TEXT    DEFAULT '📚',
    created_at      TEXT    DEFAULT (datetime('now'))
);

-- ── 8. STUDENT SCORES ─────────────────────────────────────────
-- Exam and unit test scores per student per subject.
-- Multiple rows allowed per student+subject (history of scores).
-- exam_type: unit_test | terminal | annual | practice

CREATE TABLE IF NOT EXISTS student_scores (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    subject     TEXT    NOT NULL,
    score       REAL    NOT NULL CHECK (score >= 0 AND score <= 100),
    exam_type   TEXT    DEFAULT 'unit_test',
    date        TEXT    DEFAULT (date('now')),
    recorded_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);

-- ── 9. LEARNING HISTORY ──────────────────────────────────────
-- Tracks which videos a student has watched and completed.
-- xp_earned: awarded per completion (50 XP) + score bonus (30 XP if ≥80%)

CREATE TABLE IF NOT EXISTS learning_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    content_id  TEXT    NOT NULL REFERENCES content(id) ON DELETE CASCADE,
    subject     TEXT,
    topic       TEXT,
    completed   INTEGER DEFAULT 0 CHECK (completed IN (0,1)),
    score       INTEGER CHECK (score IS NULL OR (score >= 0 AND score <= 100)),
    xp_earned   INTEGER DEFAULT 0,
    accessed_at TEXT    DEFAULT (datetime('now'))
);

-- ── 10. STUDENT XP ───────────────────────────────────────────
-- One row per student — cumulative gamification data.
-- level: increases every 2000 XP
-- streak_days: consecutive days of activity
-- badges: JSON array e.g. '["first_video","week_streak"]'

CREATE TABLE IF NOT EXISTS student_xp (
    student_id   INTEGER PRIMARY KEY REFERENCES students(id) ON DELETE CASCADE,
    total_xp     INTEGER DEFAULT 0,
    level        INTEGER DEFAULT 1,
    streak_days  INTEGER DEFAULT 0,
    last_active  TEXT,
    badges       TEXT    DEFAULT '[]'                     -- JSON array
);

-- ═══════════════════════════════════════════════════════════════
-- INDEXES — for query performance
-- ═══════════════════════════════════════════════════════════════

-- Attendance lookups by student and date
CREATE INDEX IF NOT EXISTS idx_att_sid    ON attendance(student_id);
CREATE INDEX IF NOT EXISTS idx_att_date   ON attendance(date);

-- Alert filtering by student and open/resolved status
CREATE INDEX IF NOT EXISTS idx_alerts_sid    ON alerts(student_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_type   ON alerts(alert_type);

-- Meal lookups by student
CREATE INDEX IF NOT EXISTS idx_meals_sid  ON meals(student_id);

-- Score lookups by student
CREATE INDEX IF NOT EXISTS idx_scores_sid ON student_scores(student_id);

-- Learning history by student
CREATE INDEX IF NOT EXISTS idx_hist_sid   ON learning_history(student_id);

-- Student filtering by risk level (dashboard queries)
CREATE INDEX IF NOT EXISTS idx_students_risk ON students(dropout_risk);

-- User login lookups
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_role     ON users(role);
