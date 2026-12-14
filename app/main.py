from __future__ import annotations

import logging
from datetime import datetime
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
import bleach
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from app.database import Session
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import settings
from app.clock import utcnow
from app.database import engine, get_session, init_db
from app.models import Article, AuditLog, Category, Event, Registration, Submission, User
from app.security import (
    check_login_rate_limit,
    clear_login_attempts,
    get_current_user,
    hash_password,
    record_failed_login,
    require_admin,
    require_login,
    require_member,
    verify_csrf,
    verify_password,
)
from app.services.audit import write_audit
from app.services.helpers import render_page, slugify

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("ruang_harmoni")
BASE_DIR = Path(__file__).resolve().parent

@asynccontextmanager
async def lifespan(application: FastAPI):
    init_db()
    logger.info("Ruang Harmoni aktif dalam mode=%s database=%s", settings.mode, settings.database_url.split("@")[-1])
    yield


app = FastAPI(
    title="Ruang Harmoni",
    description="Platform edukasi dan partisipasi masyarakat — lab OWASP Top 10:2025.",
    version="1.0.0",
    debug=settings.debug,
    lifespan=lifespan,
)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie="rh_session",
    max_age=settings.session_max_age,
    same_site=settings.cookie_samesite,
    https_only=settings.cookie_secure,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")


@app.middleware("http")
async def lab_localhost_only(request: Request, call_next):
    """Lapisan tambahan: aplikasi lab hanya menerima koneksi loopback."""
    client_host = request.client.host if request.client else ""
    if client_host not in {"127.0.0.1", "::1", "testclient"}:
        return PlainTextResponse("Lab hanya boleh diakses melalui localhost.", status_code=403)
    response = await call_next(request)
    if settings.mode == "patched":
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
        )
        if request.url.path.startswith(("/member", "/admin")):
            response.headers.setdefault("Cache-Control", "no-store")
    return response


if settings.mode == "patched":
    @app.exception_handler(Exception)
    async def safe_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled exception pada %s %s", request.method, request.url.path)
        return templates.TemplateResponse(
            request=request,
            name="error.html",
            context={
                "request": request,
                "current_user": None,
                "csrf_token": "",
                "categories": [],
                "status_code": 500,
                "message": "Terjadi kesalahan internal. Silakan coba kembali.",
            },
            status_code=500,
        )


def _redirect(path: str, code: int = 303) -> RedirectResponse:
    return RedirectResponse(url=path, status_code=code)


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is not None:
        parsed = parsed.replace(tzinfo=None)
    return parsed


def _unique_slug(session: Session, model, title: str, current_id: Optional[int] = None) -> str:
    base = slugify(title)
    slug = base
    counter = 2
    while True:
        statement = select(model).where(model.slug == slug)
        existing = session.exec(statement).first()
        if existing is None or existing.id == current_id:
            return slug
        slug = f"{base}-{counter}"
        counter += 1


def _categories(session: Session):
    return session.exec(select(Category).order_by(Category.name)).all()


def _article_content(article: Article):
    # LAB ONLY: mode rentan menganggap konten artikel tepercaya (stored XSS demo).
    if settings.mode == "vulnerable":
        return Markup(article.content)
    safe_html = bleach.clean(
        article.content,
        tags={"p", "br", "strong", "em", "ul", "ol", "li", "h2", "h3", "blockquote"},
        attributes={},
        strip=True,
    )
    return Markup(safe_html)


@app.get("/", response_class=HTMLResponse)
def home(request: Request, session: Session = Depends(get_session)):
    articles = session.exec(
        select(Article).where(Article.status == "Published").order_by(Article.published_at.desc()).limit(3)
    ).all()
    events = session.exec(
        select(Event).where(Event.status == "Published").order_by(Event.start_at).limit(3)
    ).all()
    return render_page(templates, request, "public/home.html", session, articles=articles, events=events)


@app.get("/articles", response_class=HTMLResponse)
def article_list(request: Request, q: str = "", category: str = "", session: Session = Depends(get_session)):
    if settings.mode == "vulnerable" and q:
        # LAB ONLY: raw SQL f-string sengaja rentan SQL Injection (A05).
        raw = text(
            "SELECT id FROM articles WHERE status = 'Published' "
            f"AND title LIKE '%{q}%'"
        )
        rows = session.exec(raw).all()
        ids = [row[0] for row in rows]
        articles = [session.get(Article, article_id) for article_id in ids]
        articles = [a for a in articles if a is not None and a.status == "Published"]
    else:
        statement = select(Article).where(Article.status == "Published")
        if q:
            pattern = f"%{q}%"
            statement = statement.where((Article.title.ilike(pattern)) | (Article.content.ilike(pattern)))
        if category:
            category_obj = session.exec(select(Category).where(Category.slug == category)).first()
            if category_obj:
                statement = statement.where(Article.category_id == category_obj.id)
            else:
                statement = statement.where(Article.id == -1)
        articles = session.exec(statement.order_by(Article.published_at.desc())).all()
    if category and settings.mode == "vulnerable":
        category_obj = session.exec(select(Category).where(Category.slug == category)).first()
        if category_obj:
            articles = [a for a in articles if a.category_id == category_obj.id]
    return render_page(
        templates, request, "public/articles.html", session,
        articles=articles, q=q, selected_category=category,
    )


@app.get("/articles/{slug}", response_class=HTMLResponse)
def article_detail(slug: str, request: Request, session: Session = Depends(get_session)):
    article = session.exec(select(Article).where(Article.slug == slug, Article.status == "Published")).first()
    if not article:
        raise HTTPException(status_code=404, detail="Artikel tidak ditemukan.")
    category = session.get(Category, article.category_id)
    return render_page(
        templates, request, "public/article_detail.html", session,
        article=article, article_content=_article_content(article), category=category,
    )


@app.get("/events", response_class=HTMLResponse)
def event_list(request: Request, category: str = "", session: Session = Depends(get_session)):
    statement = select(Event).where(Event.status == "Published").order_by(Event.start_at)
    if category:
        category_obj = session.exec(select(Category).where(Category.slug == category)).first()
        if category_obj:
            statement = statement.where(Event.category_id == category_obj.id)
        else:
            statement = statement.where(Event.id == -1)
    events = session.exec(statement).all()
    return render_page(templates, request, "public/events.html", session, events=events, selected_category=category)


@app.get("/contributions", response_class=HTMLResponse)
def public_contributions(request: Request, session: Session = Depends(get_session)):
    submissions = session.exec(
        select(Submission).where(Submission.status == "Approved").order_by(Submission.created_at.desc())
    ).all()
    rows = [(item, session.get(Category, item.category_id)) for item in submissions]
    return render_page(templates, request, "public/contributions.html", session, rows=rows)


@app.get("/events/{event_id}", response_class=HTMLResponse)
def event_detail(event_id: int, request: Request, session: Session = Depends(get_session)):
    event = session.get(Event, event_id)
    if not event or event.status != "Published":
        raise HTTPException(status_code=404, detail="Kegiatan tidak ditemukan.")
    registered_count = len(session.exec(
        select(Registration).where(Registration.event_id == event_id, Registration.status != "Cancelled")
    ).all())
    user = get_current_user(request, session)
    already_registered = False
    if user:
        already_registered = session.exec(
            select(Registration).where(
                Registration.event_id == event_id,
                Registration.user_id == user.id,
                Registration.status != "Cancelled",
            )
        ).first() is not None
    return render_page(
        templates, request, "public/event_detail.html", session,
        event=event, registered_count=registered_count, already_registered=already_registered,
    )


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, session: Session = Depends(get_session)):
    return render_page(templates, request, "auth/register.html", session)


@app.post("/register")
def register_user(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    role: str = Form("member"),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    name = name.strip()
    email = email.strip().lower()
    if len(name) < 2 or len(name) > 100 or "@" not in email or len(password) < 8:
        return render_page(
            templates, request, "auth/register.html", session,
            error="Nama/email tidak valid atau password kurang dari 8 karakter.",
        )
    existing = session.exec(select(User).where(User.email == email)).first()
    if existing:
        return render_page(templates, request, "auth/register.html", session, error="Email sudah digunakan.")
    assigned_role = role if settings.mode == "vulnerable" else "member"
    if assigned_role not in {"member", "admin"}:
        assigned_role = "member"
    user = User(name=name, email=email, password_hash=hash_password(password), role=assigned_role)
    session.add(user)
    try:
        session.commit()
        session.refresh(user)
    except IntegrityError:
        session.rollback()
        return render_page(templates, request, "auth/register.html", session, error="Registrasi gagal. Periksa kembali data.")
    write_audit(session, request, "user_registered", "user", user.id, user.id, {"role": user.role})
    return _redirect("/login?account_created=1")


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, session: Session = Depends(get_session)):
    user = get_current_user(request, session)
    if user:
        return _redirect("/admin" if user.role == "admin" else "/member")
    return render_page(templates, request, "auth/login.html", session, registered=request.query_params.get("account_created") == "1")


@app.post("/login")
def login_user(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    client_ip = request.client.host if request.client else "unknown"
    try:
        check_login_rate_limit(client_ip)
    except HTTPException as exc:
        write_audit(session, request, "login_rate_limited", "authentication", None, None, {"reason": "rate_limit"})
        return render_page(templates, request, "auth/login.html", session, error=exc.detail, response_status=429)
    user = session.exec(select(User).where(User.email == email.strip().lower())).first()
    if not user or not user.is_active or not verify_password(password, user.password_hash):
        record_failed_login(client_ip)
        write_audit(session, request, "login_failed", "user", user.id if user else None, user.id if user else None)
        return render_page(templates, request, "auth/login.html", session, error="Email atau password tidak sesuai.")
    clear_login_attempts(client_ip)
    request.session.clear()
    request.session["user_id"] = user.id
    write_audit(session, request, "login_success", "user", user.id, user.id)
    return _redirect("/admin" if user.role == "admin" else "/member")


@app.post("/logout")
def logout_user(request: Request, csrf_token: str = Form(""), session: Session = Depends(get_session)):
    verify_csrf(request, csrf_token)
    user = get_current_user(request, session)
    if user:
        write_audit(session, request, "logout", "user", user.id, user.id)
    request.session.clear()
    return _redirect("/")


@app.get("/member", response_class=HTMLResponse)
def member_dashboard(request: Request, session: Session = Depends(get_session)):
    user = require_member(request, session)
    registrations = session.exec(select(Registration).where(Registration.user_id == user.id).order_by(Registration.registered_at.desc())).all()
    submissions = session.exec(select(Submission).where(Submission.user_id == user.id).order_by(Submission.created_at.desc())).all()
    return render_page(templates, request, "member/dashboard.html", session, registrations=registrations, submissions=submissions)


@app.get("/member/profile", response_class=HTMLResponse)
def member_profile(request: Request, session: Session = Depends(get_session)):
    user = require_member(request, session)
    return render_page(templates, request, "member/profile.html", session, profile=user)


@app.post("/member/profile")
def update_profile(
    request: Request,
    name: str = Form(...),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    user = require_member(request, session)
    name = name.strip()
    if len(name) < 2 or len(name) > 100:
        return render_page(templates, request, "member/profile.html", session, profile=user, error="Nama harus 2-100 karakter.")
    user.name = name
    user.updated_at = utcnow()
    session.add(user)
    session.commit()
    write_audit(session, request, "profile_updated", "user", user.id, user.id)
    return _redirect("/member/profile?updated=1")


@app.post("/member/events/{event_id}/register")
def register_event(
    event_id: int,
    request: Request,
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    user = require_member(request, session)
    event = session.get(Event, event_id)
    if not event or event.status != "Published":
        raise HTTPException(status_code=404, detail="Kegiatan tidak tersedia.")

    # PostgreSQL row lock menyerialisasi pendaftaran pada event yang sama saat mode Patched.
    if settings.mode == "patched":
        event = session.execute(select(Event).where(Event.id == event_id).with_for_update()).scalar_one()
        if event.status != "Published":
            raise HTTPException(status_code=404, detail="Kegiatan tidak tersedia.")

    # LAB ONLY: versi rentan mengabaikan batas waktu, kapasitas, dan duplikasi pendaftaran (A06).
    if settings.mode == "patched":
        now = utcnow()
        if now > event.registration_deadline:
            raise HTTPException(status_code=400, detail="Batas pendaftaran sudah lewat.")
        existing_registration = session.exec(
            select(Registration).where(
                Registration.user_id == user.id,
                Registration.event_id == event.id,
            )
        ).first()
        if existing_registration and existing_registration.status != "Cancelled":
            raise HTTPException(status_code=409, detail="Kamu sudah terdaftar pada kegiatan ini.")
        count = len(session.exec(
            select(Registration).where(
                Registration.event_id == event.id,
                Registration.status != "Cancelled",
            )
        ).all())
        if count >= event.capacity:
            raise HTTPException(status_code=409, detail="Kuota kegiatan sudah penuh.")

    if settings.mode == "patched" and existing_registration is not None:
        existing_registration.status = "Registered"
        existing_registration.updated_at = utcnow()
        registration = existing_registration
    else:
        registration = Registration(user_id=user.id, event_id=event.id, status="Registered")
        session.add(registration)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=409, detail="Pendaftaran sudah ada atau data tidak valid.")
    write_audit(session, request, "event_registration_created", "registration", registration.id, user.id, {"event_id": event.id})
    return _redirect("/member/registrations?registered=1")


@app.get("/member/registrations", response_class=HTMLResponse)
def member_registrations(request: Request, session: Session = Depends(get_session)):
    user = require_member(request, session)
    registrations = session.exec(select(Registration).where(Registration.user_id == user.id).order_by(Registration.registered_at.desc())).all()
    items = [(reg, session.get(Event, reg.event_id)) for reg in registrations]
    return render_page(templates, request, "member/registrations.html", session, items=items)


@app.get("/member/submissions", response_class=HTMLResponse)
def member_submissions(request: Request, session: Session = Depends(get_session)):
    user = require_member(request, session)
    submissions = session.exec(select(Submission).where(Submission.user_id == user.id).order_by(Submission.created_at.desc())).all()
    return render_page(templates, request, "member/submissions.html", session, submissions=submissions)


@app.get("/member/submissions/new", response_class=HTMLResponse)
def new_submission_page(request: Request, session: Session = Depends(get_session)):
    require_member(request, session)
    return render_page(templates, request, "member/submission_form.html", session, categories=_categories(session))


@app.post("/member/submissions/new")
def create_submission(
    request: Request,
    title: str = Form(...),
    category_id: int = Form(...),
    description: str = Form(...),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    user = require_member(request, session)
    category = session.get(Category, category_id)
    if not category or len(title.strip()) < 4 or len(description.strip()) < 10:
        return render_page(templates, request, "member/submission_form.html", session, categories=_categories(session), error="Lengkapi judul, kategori, dan deskripsi (minimal 10 karakter).")
    submission = Submission(user_id=user.id, category_id=category_id, title=title.strip(), description=description.strip())
    session.add(submission)
    session.commit()
    session.refresh(submission)
    write_audit(session, request, "submission_created", "submission", submission.id, user.id)
    return _redirect("/member/submissions?submitted=1")


@app.get("/member/submissions/{submission_id}", response_class=HTMLResponse)
def member_submission_detail(submission_id: int, request: Request, session: Session = Depends(get_session)):
    user = require_member(request, session)
    submission = session.get(Submission, submission_id)
    if not submission:
        raise HTTPException(status_code=404, detail="Pengajuan tidak ditemukan.")
    # LAB ONLY: versi rentan menghilangkan pemeriksaan ownership (IDOR / A01).
    if settings.mode == "patched" and submission.user_id != user.id:
        raise HTTPException(status_code=403, detail="Kamu tidak memiliki akses ke pengajuan ini.")
    category = session.get(Category, submission.category_id)
    return render_page(templates, request, "member/submission_detail.html", session, submission=submission, category=category)


@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request, session: Session = Depends(get_session)):
    admin = require_admin(request, session)
    counts = {
        "articles": len(session.exec(select(Article)).all()),
        "events": len(session.exec(select(Event)).all()),
        "registrations": len(session.exec(select(Registration)).all()),
        "submissions": len(session.exec(select(Submission)).all()),
        "pending": len(session.exec(select(Submission).where(Submission.status == "Pending")).all()),
    }
    return render_page(templates, request, "admin/dashboard.html", session, counts=counts)


@app.get("/admin/articles", response_class=HTMLResponse)
def admin_articles(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    articles = session.exec(select(Article).order_by(Article.created_at.desc())).all()
    return render_page(templates, request, "admin/articles.html", session, articles=articles)


@app.get("/admin/articles/new", response_class=HTMLResponse)
def admin_article_new_page(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    return render_page(templates, request, "admin/article_form.html", session, article=None, categories=_categories(session))


@app.post("/admin/articles/new")
def admin_article_create(
    request: Request,
    title: str = Form(...),
    category_id: int = Form(...),
    excerpt: str = Form(""),
    content: str = Form(...),
    status_value: str = Form("Draft", alias="status"),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    category = session.get(Category, category_id)
    if not category or len(title.strip()) < 4 or len(content.strip()) < 10:
        return render_page(templates, request, "admin/article_form.html", session, article=None, categories=_categories(session), error="Data artikel belum lengkap.")
    if status_value not in {"Draft", "Published"}:
        status_value = "Draft"
    article = Article(
        category_id=category_id,
        author_id=admin.id,
        title=title.strip(),
        slug=_unique_slug(session, Article, title),
        excerpt=excerpt.strip(),
        content=content,
        status=status_value,
        published_at=utcnow() if status_value == "Published" else None,
    )
    session.add(article)
    session.commit()
    session.refresh(article)
    write_audit(session, request, "article_created", "article", article.id, admin.id)
    return _redirect("/admin/articles")


@app.get("/admin/articles/{article_id}/edit", response_class=HTMLResponse)
def admin_article_edit_page(article_id: int, request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    article = session.get(Article, article_id)
    if not article:
        raise HTTPException(status_code=404, detail="Artikel tidak ditemukan.")
    return render_page(templates, request, "admin/article_form.html", session, article=article, categories=_categories(session))


@app.post("/admin/articles/{article_id}/edit")
def admin_article_update(
    article_id: int,
    request: Request,
    title: str = Form(...),
    category_id: int = Form(...),
    excerpt: str = Form(""),
    content: str = Form(...),
    status_value: str = Form("Draft", alias="status"),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    article = session.get(Article, article_id)
    if not article:
        raise HTTPException(status_code=404, detail="Artikel tidak ditemukan.")
    if not session.get(Category, category_id):
        raise HTTPException(status_code=400, detail="Kategori tidak valid.")
    old_status = article.status
    article.title = title.strip()
    article.slug = _unique_slug(session, Article, title, article.id)
    article.category_id = category_id
    article.excerpt = excerpt.strip()
    article.content = content
    article.status = status_value if status_value in {"Draft", "Published"} else "Draft"
    if article.status == "Published" and old_status != "Published":
        article.published_at = utcnow()
    article.updated_at = utcnow()
    session.add(article)
    session.commit()
    write_audit(session, request, "article_updated", "article", article.id, admin.id)
    return _redirect("/admin/articles")


@app.post("/admin/articles/{article_id}/delete")
def admin_article_delete(article_id: int, request: Request, csrf_token: str = Form(""), session: Session = Depends(get_session)):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    article = session.get(Article, article_id)
    if article:
        session.delete(article)
        session.commit()
        write_audit(session, request, "article_deleted", "article", article_id, admin.id)
    return _redirect("/admin/articles")


@app.get("/admin/events", response_class=HTMLResponse)
def admin_events(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    events = session.exec(select(Event).order_by(Event.start_at)).all()
    return render_page(templates, request, "admin/events.html", session, events=events)


@app.get("/admin/events/new", response_class=HTMLResponse)
def admin_event_new_page(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    return render_page(templates, request, "admin/event_form.html", session, event=None, categories=_categories(session))


@app.post("/admin/events/new")
def admin_event_create(
    request: Request,
    title: str = Form(...),
    category_id: int = Form(...),
    description: str = Form(...),
    location: str = Form(...),
    start_at: str = Form(...),
    end_at: str = Form(...),
    capacity: int = Form(...),
    registration_deadline: str = Form(...),
    status_value: str = Form("Draft", alias="status"),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    try:
        start_dt, end_dt, deadline_dt = map(_parse_datetime, (start_at, end_at, registration_deadline))
    except ValueError:
        return render_page(templates, request, "admin/event_form.html", session, event=None, categories=_categories(session), error="Format tanggal/waktu tidak valid.")
    if not session.get(Category, category_id) or capacity < 1 or end_dt <= start_dt or len(title.strip()) < 4:
        return render_page(templates, request, "admin/event_form.html", session, event=None, categories=_categories(session), error="Periksa kategori, judul, kapasitas, dan rentang waktu.")
    if status_value not in {"Draft", "Published", "Closed", "Completed", "Cancelled"}:
        status_value = "Draft"
    event = Event(
        category_id=category_id,
        created_by=admin.id,
        title=title.strip(),
        description=description.strip(),
        location=location.strip(),
        start_at=start_dt,
        end_at=end_dt,
        capacity=capacity,
        registration_deadline=deadline_dt,
        status=status_value,
    )
    session.add(event)
    session.commit()
    session.refresh(event)
    write_audit(session, request, "event_created", "event", event.id, admin.id)
    return _redirect("/admin/events")


@app.get("/admin/events/{event_id}/edit", response_class=HTMLResponse)
def admin_event_edit_page(event_id: int, request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    event = session.get(Event, event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Kegiatan tidak ditemukan.")
    return render_page(templates, request, "admin/event_form.html", session, event=event, categories=_categories(session))


@app.post("/admin/events/{event_id}/edit")
def admin_event_update(
    event_id: int,
    request: Request,
    title: str = Form(...),
    category_id: int = Form(...),
    description: str = Form(...),
    location: str = Form(...),
    start_at: str = Form(...),
    end_at: str = Form(...),
    capacity: int = Form(...),
    registration_deadline: str = Form(...),
    status_value: str = Form("Draft", alias="status"),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    event = session.get(Event, event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Kegiatan tidak ditemukan.")
    try:
        start_dt, end_dt, deadline_dt = map(_parse_datetime, (start_at, end_at, registration_deadline))
    except ValueError:
        raise HTTPException(status_code=400, detail="Format tanggal/waktu tidak valid.")
    if not session.get(Category, category_id) or capacity < 1 or end_dt <= start_dt:
        raise HTTPException(status_code=400, detail="Data kegiatan tidak valid.")
    event.title = title.strip()
    event.category_id = category_id
    event.description = description.strip()
    event.location = location.strip()
    event.start_at = start_dt
    event.end_at = end_dt
    event.capacity = capacity
    event.registration_deadline = deadline_dt
    event.status = status_value if status_value in {"Draft", "Published", "Closed", "Completed", "Cancelled"} else "Draft"
    event.updated_at = utcnow()
    session.add(event)
    session.commit()
    write_audit(session, request, "event_updated", "event", event.id, admin.id)
    return _redirect("/admin/events")


@app.post("/admin/events/{event_id}/delete")
def admin_event_delete(event_id: int, request: Request, csrf_token: str = Form(""), session: Session = Depends(get_session)):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    event = session.get(Event, event_id)
    if event:
        registrations = session.exec(select(Registration).where(Registration.event_id == event_id)).all()
        if registrations:
            event.status = "Cancelled"
            session.add(event)
        else:
            session.delete(event)
        session.commit()
        write_audit(session, request, "event_deleted_or_cancelled", "event", event_id, admin.id)
    return _redirect("/admin/events")


@app.get("/admin/registrations", response_class=HTMLResponse)
def admin_registrations(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    registrations = session.exec(select(Registration).order_by(Registration.registered_at.desc())).all()
    rows = [(r, session.get(User, r.user_id), session.get(Event, r.event_id)) for r in registrations]
    return render_page(templates, request, "admin/registrations.html", session, rows=rows)


@app.post("/admin/registrations/{registration_id}/status")
def admin_registration_status(
    registration_id: int,
    request: Request,
    status_value: str = Form(..., alias="status"),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    registration = session.get(Registration, registration_id)
    if not registration:
        raise HTTPException(status_code=404, detail="Pendaftaran tidak ditemukan.")
    if status_value not in {"Registered", "Cancelled", "Attended"}:
        raise HTTPException(status_code=400, detail="Status tidak valid.")
    registration.status = status_value
    registration.updated_at = utcnow()
    session.add(registration)
    session.commit()
    write_audit(session, request, "registration_status_changed", "registration", registration.id, admin.id, {"status": status_value})
    return _redirect("/admin/registrations")


@app.get("/admin/submissions", response_class=HTMLResponse)
def admin_submissions(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    submissions = session.exec(select(Submission).order_by(Submission.created_at.desc())).all()
    rows = [(s, session.get(User, s.user_id), session.get(Category, s.category_id)) for s in submissions]
    return render_page(templates, request, "admin/submissions.html", session, rows=rows)


@app.post("/admin/submissions/{submission_id}/review")
def admin_review_submission(
    submission_id: int,
    request: Request,
    status_value: str = Form(..., alias="status"),
    admin_note: str = Form(""),
    csrf_token: str = Form(""),
    session: Session = Depends(get_session),
):
    verify_csrf(request, csrf_token)
    admin = require_admin(request, session)
    submission = session.get(Submission, submission_id)
    if not submission:
        raise HTTPException(status_code=404, detail="Pengajuan tidak ditemukan.")
    if status_value not in {"Approved", "Rejected", "Pending"}:
        raise HTTPException(status_code=400, detail="Status tidak valid.")
    submission.status = status_value
    submission.admin_note = admin_note.strip()[:2000]
    submission.reviewed_by = admin.id
    submission.reviewed_at = utcnow()
    submission.updated_at = utcnow()
    session.add(submission)
    session.commit()
    write_audit(session, request, "submission_reviewed", "submission", submission.id, admin.id, {"status": status_value})
    return _redirect("/admin/submissions")


@app.get("/admin/audit-logs", response_class=HTMLResponse)
def admin_audit_logs(request: Request, session: Session = Depends(get_session)):
    require_admin(request, session)
    logs = session.exec(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(200)).all()
    return render_page(templates, request, "admin/audit_logs.html", session, logs=logs)


@app.get("/lab/config", response_class=HTMLResponse)
def lab_config(request: Request, session: Session = Depends(get_session)):
    if settings.mode == "patched":
        require_admin(request, session)
    return render_page(
        templates, request, "lab/config.html", session,
        config_info={
            "mode": settings.mode,
            "debug": settings.debug,
            "cookie_secure": settings.cookie_secure,
            "cookie_samesite": settings.cookie_samesite,
            "security_headers": settings.mode == "patched",
            "login_rate_limit": settings.mode == "patched",
            "audit_logging": settings.mode == "patched",
        },
    )


@app.get("/lab/trigger-error")
def trigger_lab_error():
    # Endpoint ini sengaja menimbulkan exceptional condition untuk membandingkan A10.
    raise RuntimeError("LAB_SIMULATED_EXCEPTION: detail internal tidak boleh terekspos pada versi patched")


@app.get("/health")
def health():
    return {"status": "ok", "application": "Ruang Harmoni", "mode": settings.mode}
