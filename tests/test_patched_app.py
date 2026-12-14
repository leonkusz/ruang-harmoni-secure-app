from datetime import datetime, timedelta

from sqlalchemy import select

from app.database import Session
from app.clock import utcnow

from app.database import engine
from app.models import Article, AuditLog, Category, Event, Registration, Submission, User
from app.security import hash_password
from tests.conftest import extract_csrf


def login(client, email="member@ruangharmoni.local", password="Member123!Lab"):
    page = client.get("/login")
    token = extract_csrf(page.text)
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": token},
        follow_redirects=False,
    )


def test_home_and_public_pages(client):
    assert client.get("/").status_code == 200
    assert client.get("/articles").status_code == 200
    assert client.get("/events").status_code == 200
    assert client.get("/health").json()["mode"] == "patched"


def test_member_login_and_admin_route_denied(client):
    response = login(client)
    assert response.status_code == 303
    assert response.headers["location"] == "/member"
    assert client.get("/member").status_code == 200
    assert client.get("/admin").status_code == 403


def test_admin_can_access_admin_dashboard(client):
    response = login(client, "admin@ruangharmoni.local", "Admin123!Lab")
    assert response.status_code == 303
    assert response.headers["location"] == "/admin"
    assert client.get("/admin").status_code == 200


def test_public_registration_cannot_assign_admin_role(client):
    page = client.get("/register")
    token = extract_csrf(page.text)
    response = client.post(
        "/register",
        data={
            "name": "Penguji Role",
            "email": "role-test@ruangharmoni.local",
            "password": "TestPassword123!",
            "role": "admin",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    with Session(engine) as session:
        user = session.exec(select(User).where(User.email == "role-test@ruangharmoni.local")).first()
        assert user is not None
        assert user.role == "member"


def test_submission_owner_check_blocks_idor(client):
    with Session(engine) as session:
        category = session.exec(select(Category).where(Category.slug == "lingkungan")).first()
        other = User(
            name="Member Kedua",
            email="member-b@ruangharmoni.local",
            password_hash=hash_password("MemberB123!Lab"),
            role="member",
        )
        session.add(other)
        session.commit()
        session.refresh(other)
        submission = Submission(
            user_id=other.id,
            category_id=category.id,
            title="Pengajuan rahasia Member B",
            description="Pengajuan milik akun kedua untuk uji kepemilikan data.",
        )
        session.add(submission)
        session.commit()
        session.refresh(submission)
        submission_id = submission.id

    assert login(client).status_code == 303
    response = client.get(f"/member/submissions/{submission_id}")
    assert response.status_code == 403


def test_csrf_required_for_state_change(client):
    response = client.post(
        "/register",
        data={"name": "CSRF Test", "email": "csrf@ruangharmoni.local", "password": "Password123!"},
    )
    assert response.status_code == 403


def test_patched_security_headers_present(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert "content-security-policy" in response.headers


def test_patched_search_does_not_turn_input_into_sql(client):
    response = client.get("/articles", params={"q": "' OR 1=1-- "})
    assert response.status_code == 200
    assert "Pengetahuan untuk hidup lebih harmonis" in response.text


def test_patched_login_rate_limit(client):
    page = client.get("/login")
    token = extract_csrf(page.text)
    last = None
    for _ in range(6):
        last = client.post(
            "/login",
            data={"email": "member@ruangharmoni.local", "password": "wrong", "csrf_token": token},
            follow_redirects=False,
        )
    assert last.status_code == 429


def test_patched_exception_does_not_leak_traceback(client):
    response = client.get("/lab/trigger-error")
    assert response.status_code == 500
    assert "Traceback" not in response.text
    assert "SECRET_KEY" not in response.text


def test_patched_stored_html_is_sanitized(client):
    with Session(engine) as session:
        admin = session.exec(select(User).where(User.role == "admin")).first()
        category = session.exec(select(Category).where(Category.slug == "budaya")).first()
        article = Article(
            category_id=category.id,
            author_id=admin.id,
            title="Artikel Uji Sanitasi",
            slug="artikel-uji-sanitasi",
            excerpt="Pengujian sanitasi HTML",
            content="<script>alert('RH-XSS')</script><p>Konten aman</p>",
            status="Published",
            published_at=utcnow(),
        )
        session.add(article)
        session.commit()
    response = client.get("/articles/artikel-uji-sanitasi")
    assert response.status_code == 200
    assert "<script>" not in response.text
    assert "Konten aman" in response.text


def test_member_can_register_event_once(client):
    assert login(client).status_code == 303
    page = client.get("/events/1")
    token = extract_csrf(page.text)
    first = client.post(
        "/member/events/1/register",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert first.status_code == 303
    second = client.post(
        "/member/events/1/register",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert second.status_code == 409


def test_member_submission_can_be_moderated_and_logged(client):
    assert login(client).status_code == 303
    page = client.get("/member/submissions/new")
    token = extract_csrf(page.text)
    created = client.post(
        "/member/submissions/new",
        data={
            "title": "Aksi Bersih Lingkungan",
            "category_id": "1",
            "description": "Mengajak warga membersihkan area taman setiap akhir pekan.",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert created.status_code == 303

    # Logout sebagai Member, lalu masuk sebagai Admin.
    member_page = client.get("/member")
    logout_token = extract_csrf(member_page.text)
    client.post("/logout", data={"csrf_token": logout_token}, follow_redirects=False)
    assert login(client, "admin@ruangharmoni.local", "Admin123!Lab").status_code == 303

    with Session(engine) as session:
        submission = session.exec(
            select(Submission).where(Submission.title == "Aksi Bersih Lingkungan")
        ).first()
        assert submission is not None
        submission_id = submission.id

    admin_page = client.get("/admin/submissions")
    admin_token = extract_csrf(admin_page.text)
    reviewed = client.post(
        f"/admin/submissions/{submission_id}/review",
        data={"status": "Approved", "admin_note": "Usulan dapat dilanjutkan.", "csrf_token": admin_token},
        follow_redirects=False,
    )
    assert reviewed.status_code == 303

    with Session(engine) as session:
        submission = session.get(Submission, submission_id)
        assert submission.status == "Approved"
        audit = session.exec(
            select(AuditLog).where(AuditLog.action == "submission_reviewed")
        ).first()
        assert audit is not None
    public_page = client.get("/contributions")
    assert public_page.status_code == 200
    assert "Aksi Bersih Lingkungan" in public_page.text


def test_admin_can_publish_article(client):
    assert login(client, "admin@ruangharmoni.local", "Admin123!Lab").status_code == 303
    page = client.get("/admin/articles/new")
    token = extract_csrf(page.text)
    response = client.post(
        "/admin/articles/new",
        data={
            "title": "Edukasi Uji Fungsional",
            "category_id": "1",
            "excerpt": "Artikel untuk menguji proses publikasi.",
            "content": "<p>Konten uji publikasi.</p>",
            "status": "Published",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    with Session(engine) as session:
        article = session.exec(select(Article).where(Article.slug == "edukasi-uji-fungsional")).first()
        assert article is not None
        assert article.status == "Published"
    assert client.get("/articles/edukasi-uji-fungsional").status_code == 200
