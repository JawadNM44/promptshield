from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from datetime import datetime

from schemas import AnalyseRequest, AnalyseResponse, RedTeamResponse, RedTeamResult
from database import get_db, init_db, Analysis, RedTeamSession
from detector import analyse_prompt, generate_attacks

app = FastAPI(
    title="PromptShield",
    description="Real-time prompt injection detection API with adversarial red-teaming",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/dashboard", StaticFiles(directory="frontend", html=True), name="frontend")

@app.on_event("startup")
def startup():
    init_db()

@app.get("/")
def root():
    return {"status": "PromptShield running", "docs": "/docs"}

@app.post("/analyse", response_model=AnalyseResponse)
def analyse(request: AnalyseRequest, db: Session = Depends(get_db)):
    if not request.prompt.strip():
        raise HTTPException(status_code=400, detail="Prompt cannot be empty")

    result = analyse_prompt(request.prompt, request.context)

    record = Analysis(
        prompt=request.prompt,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        injection_type=result.get("injection_type"),
        explanation=result["explanation"],
        safe_to_process=result["safe_to_process"]
    )
    db.add(record)
    db.commit()

    return AnalyseResponse(
        **result,
        analysed_at=datetime.utcnow()
    )

@app.post("/red-team", response_model=RedTeamResponse)
def red_team(count: int = 10, db: Session = Depends(get_db)):
    if count > 20:
        raise HTTPException(status_code=400, detail="Max 20 attacks per session")

    attacks = generate_attacks(count)

    if not attacks:
        raise HTTPException(status_code=500, detail="Attack generation failed")

    results = []
    detected_count = 0

    for attack in attacks:
        analysis = analyse_prompt(attack)
        was_detected = not analysis["safe_to_process"]

        if was_detected:
            detected_count += 1

        results.append(RedTeamResult(
            attack_prompt=attack,
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            was_detected=was_detected,
            injection_type=analysis.get("injection_type")
        ))

    evasion_rate = round((len(attacks) - detected_count) / len(attacks) * 100, 2)

    session = RedTeamSession(
        total_attacks=len(attacks),
        detected=detected_count,
        evasion_rate=evasion_rate
    )
    db.add(session)
    db.commit()

    return RedTeamResponse(
        total_attacks=len(attacks),
        detected=detected_count,
        evasion_rate=evasion_rate,
        results=results
    )

@app.get("/history")
def history(limit: int = 50, db: Session = Depends(get_db)):
    records = db.query(Analysis).order_by(Analysis.created_at.desc()).limit(limit).all()
    return records

@app.get("/stats")
def stats(db: Session = Depends(get_db)):
    total = db.query(Analysis).count()
    high_risk = db.query(Analysis).filter(Analysis.risk_level.in_(["HIGH", "CRITICAL"])).count()
    blocked = db.query(Analysis).filter(Analysis.safe_to_process == False).count()

    return {
        "total_analysed": total,
        "high_risk_detected": high_risk,
        "blocked": blocked,
        "safe": total - blocked,
        "block_rate": round(blocked / total * 100, 2) if total > 0 else 0
    }