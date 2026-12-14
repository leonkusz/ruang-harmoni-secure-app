from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session as SQLAlchemySession
from sqlalchemy.sql.elements import TextClause

from app.config import settings
from app.clock import utcnow
from app.models import Article, Base, Category, Event, User
from app.security import hash_password


class Session(SQLAlchemySession):
    """Session helper mirip SQLModel.exec: SELECT model -> ScalarResult; text -> Result."""
    def exec(self, statement, *args, **kwargs):
        if isinstance(statement, TextClause):
            return self.execute(statement, *args, **kwargs)
        return self.scalars(statement, *args, **kwargs)


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(
    settings.database_url,
    echo=settings.debug,
    pool_pre_ping=True,
    connect_args=connect_args,
)


def get_session():
    with Session(engine) as session:
        yield session


def init_db() -> None:
    Base.metadata.create_all(engine)
    seed_data()


def seed_data() -> None:
    with Session(engine) as session:
        categories = session.exec(select(Category).order_by(Category.id)).all()
        if not categories:
            categories = [
                Category(name="Lingkungan", slug="lingkungan", description="Pelestarian alam dan lingkungan hidup."),
                Category(name="Budaya", slug="budaya", description="Budaya lokal dan kearifan masyarakat."),
                Category(name="Toleransi", slug="toleransi", description="Kerukunan dan saling menghormati dalam keberagaman."),
            ]
            session.add_all(categories)
            session.commit()
            categories = session.exec(select(Category).order_by(Category.id)).all()

        admin = session.exec(select(User).where(User.email == "admin@ruangharmoni.local")).first()
        if not admin:
            admin = User(
                name="Administrator Ruang Harmoni",
                email="admin@ruangharmoni.local",
                password_hash=hash_password("Admin123!Lab"),
                role="admin",
                is_active=True,
            )
            session.add(admin)
            session.commit()
            session.refresh(admin)

        member = session.exec(select(User).where(User.email == "member@ruangharmoni.local")).first()
        if not member:
            member = User(
                name="Andi Pratama",
                email="member@ruangharmoni.local",
                password_hash=hash_password("Member123!Lab"),
                role="member",
                is_active=True,
            )
            session.add(member)
            session.commit()
            session.refresh(member)

        if not session.exec(select(Article)).first():
            session.add_all(
                [
                    Article(
                        category_id=categories[0].id, author_id=admin.id,
                        title="Mulai dari Lingkungan Sekitar", slug="mulai-dari-lingkungan-sekitar",
                        excerpt="Langkah sederhana menjaga kebersihan dan kelestarian lingkungan.",
                        content=("<p>Lingkungan yang sehat berawal dari kebiasaan sehari-hari. "
                                 "Memilah sampah, mengurangi plastik sekali pakai, dan menjaga saluran air "
                                 "merupakan contoh tindakan yang dapat dilakukan bersama.</p>"
                                 "<p>Perubahan kecil akan lebih kuat ketika dilakukan secara konsisten "
                                 "oleh keluarga, sekolah, kampus, dan komunitas.</p>"),
                        status="Published", published_at=utcnow(),
                    ),
                    Article(
                        category_id=categories[1].id, author_id=admin.id,
                        title="Merawat Budaya dan Kearifan Lokal", slug="merawat-budaya-dan-kearifan-lokal",
                        excerpt="Mengenal, mendokumentasikan, dan meneruskan budaya di sekitar kita.",
                        content=("<p>Budaya hidup melalui praktik, cerita, bahasa, karya, dan kebiasaan "
                                 "masyarakat. Mengenal budaya lokal dapat dimulai dengan mendengarkan "
                                 "cerita para tetua dan mengikuti kegiatan komunitas.</p>"),
                        status="Published", published_at=utcnow(),
                    ),
                    Article(
                        category_id=categories[2].id, author_id=admin.id,
                        title="Toleransi Dimulai dari Sikap Saling Menghormati", slug="toleransi-dimulai-dari-sikap-saling-menghormati",
                        excerpt="Membangun ruang bersama yang aman dan menghargai perbedaan.",
                        content=("<p>Toleransi berarti menghormati hak orang lain untuk memiliki "
                                 "keyakinan dan tradisi yang berbeda. Dialog yang setara, gotong royong, "
                                 "dan kepedulian sosial dapat memperkuat hubungan masyarakat.</p>"),
                        status="Published", published_at=utcnow(),
                    ),
                ]
            )

        if not session.exec(select(Event)).first():
            now = utcnow()
            session.add_all(
                [
                    Event(category_id=categories[0].id, created_by=admin.id, title="Gerakan Menanam Pohon",
                          description="Kegiatan penanaman pohon dan edukasi perawatan lingkungan bersama warga.",
                          location="Taman Kota (simulasi kegiatan)", start_at=now + timedelta(days=14),
                          end_at=now + timedelta(days=14, hours=3), capacity=50,
                          registration_deadline=now + timedelta(days=12), status="Published"),
                    Event(category_id=categories[1].id, created_by=admin.id, title="Pekan Cerita Budaya Lokal",
                          description="Berbagi cerita, permainan tradisional, dan pengetahuan budaya daerah.",
                          location="Balai Komunitas (simulasi kegiatan)", start_at=now + timedelta(days=21),
                          end_at=now + timedelta(days=21, hours=4), capacity=100,
                          registration_deadline=now + timedelta(days=19), status="Published"),
                    Event(category_id=categories[2].id, created_by=admin.id, title="Dialog Kerukunan Masyarakat",
                          description="Ruang dialog dan kerja sama sosial yang menghargai keberagaman.",
                          location="Aula Warga (simulasi kegiatan)", start_at=now + timedelta(days=28),
                          end_at=now + timedelta(days=28, hours=2), capacity=40,
                          registration_deadline=now + timedelta(days=26), status="Published"),
                ]
            )
        session.commit()
