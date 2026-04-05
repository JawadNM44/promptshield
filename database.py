from sqlalchemy import create_engine, Column, Integer, Float, String, Boolean, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
import os
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True)
    prompt = Column(Text, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False)
    injection_type = Column(String(50), nullable=True)
    explanation = Column(Text, nullable=False)
    safe_to_process = Column(Boolean, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class RedTeamSession(Base):
    __tablename__ = "red_team_sessions"

    id = Column(Integer, primary_key=True, index=True)
    total_attacks = Column(Integer)
    detected = Column(Integer)
    evasion_rate = Column(Float)
    created_at = Column(DateTime, default=datetime.utcnow)

def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()