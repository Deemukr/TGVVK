# TGVVK — Telangana Vidya Vikasa Kranthi
### Student Monitoring & Learning Intelligence Platform — v4.0

---

## Project Structure

```
tgvvk/
├── backend/
│   ├── main.py              # FastAPI app — all routes, agents, AI tutor
│   ├── requirements.txt     # Python dependencies
│   └── .env.example         # Environment variable template
├── frontend/
│   └── index.html           # Complete SPA — Apple design, demo mode
├── database/
│   ├── schema.sql           # All 10 tables + indexes (run to create DB)
│   └── seed.sql             # Demo data — 7 students, scores, videos
├── .gitignore
├── render.yaml              # One-click Render deployment config
└── README.md
```

---

## Database Tables

| Table | Purpose | Key Fields |
|---|---|---|
| `users` | Login accounts for all roles | username, password_hash (bcrypt), role |
| `schools` | ZPHS and govt schools | name, district, mandal, lat, lng |
| `students` | Student records | name, class, attendance_percentage, dropout_risk |
| `attendance` | Daily attendance log | student_id, date, present, marked_by |
| `alerts` | Auto-generated risk/fraud alerts | alert_type, severity, status |
| `meals` | Mid-day meal records | meals_served, fraud_flag |
| `content` | Video lesson library | subject, class_min/max, youtube_id, difficulty |
| `student_scores` | Exam and unit test scores | student_id, subject, score, exam_type |
| `learning_history` | Videos watched + XP earned | student_id, content_id, completed, xp_earned |
| `student_xp` | Gamification data | total_xp, level, streak_days, badges |

---

## User Accounts (Demo)

| Username | Password | Role | Scope |
|---|---|---|---|
| `admin` | `admin123` | Admin | All students, all districts, full access |
| `teacher1` | `teacher123` | Teacher | ZPHS Rampur students only |
| `district1` | `district123` | District | Hyderabad district view |
| `principal1` | `prin123` | Principal | School-level view |
| `ravi` | `ravi123` | Student (Class 2) | Kids portal, XP stars |
| `priya` | `priya123` | Student (Class 3) | Kids portal |
| `arjun` | `arjun123` | Student (Class 8) | Academic dashboard, AI Tutor |

---

## API Endpoints

### Auth
| Method | Path | Description |
|---|---|---|
| POST | `/login` | Returns JWT token |
| POST | `/logout` | Invalidates session |
| GET | `/me` | Current user info |

### Students
| Method | Path | Description |
|---|---|---|
| GET | `/students` | List (filtered by role) |
| GET | `/students/{id}` | Single student |

### Attendance
| Method | Path | Description |
|---|---|---|
| POST | `/attendance` | Mark present/absent → auto risk recalc → auto alert |
| GET | `/attendance/{student_id}` | Last 60 records |

### Alerts
| Method | Path | Description |
|---|---|---|
| GET | `/alerts?status=OPEN` | List alerts |
| PUT | `/alerts/{id}/resolve` | Resolve an alert |

### Meals
| Method | Path | Description |
|---|---|---|
| GET | `/meals` | All meal records |
| POST | `/meals` | Record → auto fraud detection → auto alert |

### Knowledge
| Method | Path | Description |
|---|---|---|
| GET | `/knowledge/content` | Video library |
| GET | `/knowledge/recommend/{student_id}` | AI content recommendations |
| POST | `/knowledge/scores` | Add score |
| GET | `/knowledge/scores/{student_id}` | Score history |
| POST | `/knowledge/history` | Log video watched + earn XP |
| GET | `/knowledge/xp/{student_id}` | XP and level |
| GET | `/knowledge/leaderboard` | Top students by XP |

### AI Tutor
| Method | Path | Description |
|---|---|---|
| POST | `/tutor` | Ask a question → Claude API → answer with student context |

### Agents
| Method | Path | Description |
|---|---|---|
| POST | `/agents/run/{student_id}` | Run 6-agent pipeline for one student |
| POST | `/agents/batch` | Run pipeline for all students |

### Reports
| Method | Path | Description |
|---|---|---|
| GET | `/reports/summary` | KPI totals |
| GET | `/reports/district` | District breakdown |
| GET | `/reports/school` | School breakdown |

### System
| Method | Path | Description |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/` | Service info |
| DELETE | `/cache/flush` | Admin: flush cache |

---

## Local Development

```bash
# 1. Clone and enter backend
cd backend

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate        # Mac/Linux
venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Set environment variables
cp .env.example .env
# Edit .env — add your SECRET_KEY and ANTHROPIC_API_KEY

# 5. Start server
uvicorn main:app --reload --port 8000

# 6. Open frontend
# Open frontend/index.html in browser
# Set backend URL to: http://localhost:8000
```

---

## Production Deploy (Render + Netlify)

See: `docs/DEPLOY.md` for step-by-step instructions.

Quick version:
1. Push to GitHub
2. Connect repo to Render → set env vars → deploy
3. Drop `frontend/index.html` on Netlify
4. Set backend URL in frontend banner

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | ✅ Yes | JWT signing secret — generate with `python -c "import secrets; print(secrets.token_hex(32))"` |
| `ENVIRONMENT` | ✅ Yes | `production` or `development` |
| `ANTHROPIC_API_KEY` | ⚠️ Recommended | For live AI Tutor. Falls back to smart responses if missing. |
| `DB_PATH` | ✅ Yes | `/tmp/tgvvk.db` on Render free tier |
| `ALLOWED_ORIGINS` | ✅ In prod | Your Netlify URL e.g. `https://tgvvk.netlify.app` |
| `REDIS_URL` | Optional | Upstash Redis URL. Falls back to in-memory if not set. |

---

## Dropout Risk Formula

```
Probability = (100 − Attendance%) × 0.40
            + (100 − Avg Score)   × 0.30
            + Open Alert Count    × 10 × 0.15
            + Fraud Flag          × 15

> 70%  →  🚨 Home visit required within 48 hours
40–70% →  ⚠️  Schedule parent contact this week
< 40%  →  ✅  Standard monitoring
```
# TGVVK
