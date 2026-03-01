from sqlalchemy import create_engine, Column, Integer, Float, String, Boolean, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime, timezone
import os
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./promptshield.db")

# SQLite needs connect_args for thread safety; other DBs don't
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)

# Each request to your API gets its own database session
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


class Analysis(Base):
    """Logs every prompt analysis — becomes the 'analyses' table."""
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True)
    prompt = Column(Text, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False)
    injection_type = Column(String(50), nullable=True)
    explanation = Column(Text, nullable=False)
    safe_to_process = Column(Boolean, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class RedTeamSession(Base):
    """Logs each red-team session summary."""
    __tablename__ = "red_team_sessions"

    id = Column(Integer, primary_key=True, index=True)
    total_attacks = Column(Integer)
    detected = Column(Integer)
    evasion_rate = Column(Float)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


def init_db():
    """Creates all tables if they don't exist yet."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """FastAPI dependency — gives each endpoint a DB session, closes it after."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
