"""FastAPI entrypoint for AegisXAI — Dual-XAI Real-Time NIDS, Zero-Day Defense & Autonomous SOC."""

from __future__ import annotations

import io
import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from .db.database import get_db, init_db
from .db.models import AlertRecord, RetrainLog, SimulationLog
from .engine.stream_engine import InferenceService, SCENARIOS, TrafficStreamEngine
from .ml.preprocessing import ATTACK_CLASSES, FEATURE_METADATA
from .ml.trainer import retrain_with_feedback

inference_service: Optional[InferenceService] = None
stream_engine: Optional[TrafficStreamEngine] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global inference_service, stream_engine
    init_db()
    inference_service = InferenceService()
    stream_engine = TrafficStreamEngine(inference_service)
    stream_engine.start_background_loop()
    yield
    if stream_engine:
        await stream_engine.stop_background_loop()


app = FastAPI(
    title="AegisXAI API",
    description="Dual-XAI Real-Time Network Intrusion Detection, Zero-Day Defense & Autonomous SOC Response",
    version="1.0.0",
    lifespan=lifespan,
)

_raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
_allowed_origins = (
    ["*"]
    if _raw_origins == "*"
    else [o.strip().rstrip("/") for o in _raw_origins.split(",") if o.strip()]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=_raw_origins != "*",
    allow_methods=["*"],
    allow_headers=["*"],
)


class StreamControlRequest(BaseModel):
    action: Optional[str] = Field(default=None, description="start | pause | stop")
    speed: Optional[int] = Field(default=None, description="1 | 2 | 5")
    scenario: Optional[str] = Field(default=None, description="Traffic replay scenario")


class LimeExplainRequest(BaseModel):
    features: Dict[str, float]
    tier1_label: Optional[str] = None
    is_zero_day: bool = False
    flow_id: Optional[str] = None


class SimulateRequest(BaseModel):
    features: Dict[str, float]
    preset_name: Optional[str] = "Custom Perturbation"
    src_ip: str = "185.220.101.47"
    dst_ip: str = "10.0.4.15"
    src_port: int = 51422
    dst_port: Optional[int] = None
    protocol: str = "TCP"
    include_lime: bool = True
    confidence_threshold: float = 0.75


class FeedbackRequest(BaseModel):
    status: str = Field(..., description="confirmed_attack | false_positive")
    corrected_label: Optional[str] = None
    analyst_note: Optional[str] = None


def _get_services() -> tuple[InferenceService, TrafficStreamEngine]:
    if inference_service is None or stream_engine is None:
        raise HTTPException(status_code=503, detail="AegisXAI inference engine is initializing.")
    return inference_service, stream_engine


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)) -> Dict[str, Any]:
    inf, eng = _get_services()
    pending_feedback = (
        db.query(AlertRecord)
        .filter(
            AlertRecord.feedback_status.in_(["confirmed_attack", "false_positive"]),
            AlertRecord.used_for_retrain == 0,
        )
        .count()
    )
    total_alerts = db.query(AlertRecord).count()
    status = eng.get_status()
    return {
        "status": "healthy",
        "model_loaded": inf.xgb_model is not None,
        "active_classifier": inf.benchmark_report.get("active_model", "XGBoost"),
        "zero_day_guard": inf.benchmark_report.get("zero_day_model", "IsolationForest (Benign-Only)"),
        "confidence_threshold": inf.confidence_threshold,
        "avg_inference_ms": status["kpis"]["avg_inference_ms"],
        "feedback_buffer_count": pending_feedback,
        "total_persisted_alerts": total_alerts,
        "stream": status,
    }


@app.get("/api/features/metadata")
def get_feature_metadata() -> Dict[str, Any]:
    inf, _ = _get_services()
    selected = inf.preprocessor.selected_features if inf.preprocessor else list(FEATURE_METADATA.keys())
    return {
        "selected_features": selected,
        "attack_classes": ATTACK_CLASSES,
        "scenarios": SCENARIOS,
        "features": {k: v for k, v in FEATURE_METADATA.items() if k in selected},
    }


@app.post("/api/stream/control")
async def control_stream(payload: StreamControlRequest) -> Dict[str, Any]:
    _, eng = _get_services()
    status = eng.apply_control(
        action=payload.action,
        speed=payload.speed,
        scenario=payload.scenario,
    )
    await eng.broadcast({"type": "status_update", "status": status})
    return status


@app.post("/api/stream/upload")
async def upload_csv_stream(file: UploadFile = File(...)) -> Dict[str, Any]:
    _, eng = _get_services()
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a valid .csv network flow dataset.")
    content = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(content))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV: {exc}") from exc

    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV contains no rows.")

    queued = eng.load_custom_csv(df, filename=file.filename)
    status = eng.get_status()
    await eng.broadcast({"type": "status_update", "status": status})
    return {
        "message": f"Queued {queued} flows from {file.filename} for live Dual-XAI replay.",
        "queued_rows": queued,
        "status": status,
    }


@app.post("/api/explain/lime")
def explain_lime_endpoint(
    payload: LimeExplainRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inf, _ = _get_services()
    result = inf.explain_lime_only(
        raw_features=payload.features,
        tier1_label=payload.tier1_label,
        is_zero_day=payload.is_zero_day,
    )
    if payload.flow_id:
        alert = db.query(AlertRecord).filter(AlertRecord.flow_id == payload.flow_id).first()
        if alert:
            alert.lime_json = json.dumps(result["lime"])
            db.commit()
    return result


@app.post("/api/predict/simulate")
def simulate_flow(
    payload: SimulateRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    inf, _ = _get_services()
    result = inf.predict_flow(
        raw_features=payload.features,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        src_port=payload.src_port,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        scenario=payload.preset_name or "What-If Simulator",
        include_lime=payload.include_lime,
        confidence_threshold=payload.confidence_threshold,
    )

    sim_log = SimulationLog(
        preset_name=payload.preset_name,
        predicted_label=result["predicted_label"],
        confidence=result["confidence"],
        anomaly_score=result["anomaly_score"],
        is_zero_day=1 if result["is_zero_day"] else 0,
        features_json=json.dumps(result["features"]),
        shap_json=json.dumps(result["shap"]),
        lime_json=json.dumps(result["lime"]) if result["lime"] else None,
    )
    db.add(sim_log)
    db.commit()
    return result


def _serialize_alert(rec: AlertRecord) -> Dict[str, Any]:
    return {
        "id": rec.id,
        "flow_id": rec.flow_id,
        "timestamp": rec.timestamp.isoformat() if rec.timestamp else None,
        "src_ip": rec.src_ip,
        "dst_ip": rec.dst_ip,
        "src_port": rec.src_port,
        "dst_port": rec.dst_port,
        "protocol": rec.protocol,
        "scenario": rec.scenario,
        "predicted_label": rec.predicted_label,
        "tier1_label": rec.tier1_label,
        "confidence": rec.confidence,
        "anomaly_score": rec.anomaly_score,
        "is_zero_day": bool(rec.is_zero_day),
        "severity": rec.severity,
        "inference_ms": rec.inference_ms,
        "features": json.loads(rec.features_json),
        "shap": json.loads(rec.shap_json),
        "lime": json.loads(rec.lime_json) if rec.lime_json else None,
        "mitigation": json.loads(rec.mitigation_json),
        "narrative": rec.narrative,
        "feedback_status": rec.feedback_status,
        "analyst_note": rec.analyst_note,
        "corrected_label": rec.corrected_label,
        "feedback_at": rec.feedback_at.isoformat() if rec.feedback_at else None,
        "used_for_retrain": bool(rec.used_for_retrain),
    }


@app.get("/api/alerts")
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    label: Optional[str] = None,
    severity: Optional[str] = None,
    feedback_status: Optional[str] = None,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    query = db.query(AlertRecord)
    if label and label != "ALL":
        query = query.filter(AlertRecord.predicted_label == label)
    if severity and severity != "ALL":
        query = query.filter(AlertRecord.severity == severity)
    if feedback_status and feedback_status != "ALL":
        query = query.filter(AlertRecord.feedback_status == feedback_status)

    total = query.count()
    records = (
        query.order_by(desc(AlertRecord.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    pending_retrain = (
        db.query(AlertRecord)
        .filter(
            AlertRecord.feedback_status.in_(["confirmed_attack", "false_positive"]),
            AlertRecord.used_for_retrain == 0,
        )
        .count()
    )
    confirmed_count = (
        db.query(AlertRecord).filter(AlertRecord.feedback_status == "confirmed_attack").count()
    )
    fp_count = (
        db.query(AlertRecord).filter(AlertRecord.feedback_status == "false_positive").count()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "pending_retrain_count": pending_retrain,
        "confirmed_count": confirmed_count,
        "false_positive_count": fp_count,
        "items": [_serialize_alert(r) for r in records],
    }


@app.post("/api/alerts/{alert_id}/feedback")
def submit_alert_feedback(
    alert_id: int,
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if payload.status not in {"confirmed_attack", "false_positive"}:
        raise HTTPException(
            status_code=400,
            detail="status must be 'confirmed_attack' or 'false_positive'.",
        )
    rec = db.query(AlertRecord).filter(AlertRecord.id == alert_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    rec.feedback_status = payload.status
    rec.analyst_note = payload.analyst_note
    if payload.status == "false_positive":
        rec.corrected_label = "BENIGN"
    else:
        rec.corrected_label = payload.corrected_label or (
            rec.tier1_label if rec.tier1_label != "BENIGN" else "WebAttack"
        )
    rec.feedback_at = datetime.now(timezone.utc)
    rec.used_for_retrain = 0
    db.commit()
    db.refresh(rec)
    return _serialize_alert(rec)


@app.post("/api/model/retrain")
def retrain_model_from_feedback(db: Session = Depends(get_db)) -> Dict[str, Any]:
    inf, _ = _get_services()
    validated = (
        db.query(AlertRecord)
        .filter(
            AlertRecord.feedback_status.in_(["confirmed_attack", "false_positive"]),
            AlertRecord.used_for_retrain == 0,
        )
        .all()
    )
    if not validated:
        # Allow recalibration using previously validated rows if user clicks retrain with 0 new rows
        validated = (
            db.query(AlertRecord)
            .filter(AlertRecord.feedback_status.in_(["confirmed_attack", "false_positive"]))
            .order_by(desc(AlertRecord.id))
            .limit(50)
            .all()
        )

    feedback_pairs = []
    confirmed_cnt = 0
    fp_cnt = 0
    for rec in validated:
        feats = json.loads(rec.features_json)
        target = "BENIGN" if rec.feedback_status == "false_positive" else (rec.corrected_label or rec.tier1_label)
        feedback_pairs.append((feats, target))
        if rec.feedback_status == "confirmed_attack":
            confirmed_cnt += 1
        else:
            fp_cnt += 1
        rec.used_for_retrain = 1

    updated_report = retrain_with_feedback(feedback_pairs)
    inf.reload_models()

    xgb_bench = next(
        (m for m in updated_report["model_benchmarks"] if m["model"] == "XGBoost"),
        updated_report["model_benchmarks"][0],
    )
    log = RetrainLog(
        samples_incorporated=len(feedback_pairs),
        confirmed_attacks=confirmed_cnt,
        false_positives=fp_cnt,
        new_macro_f1=xgb_bench["macro_f1"],
        new_accuracy=xgb_bench["accuracy"],
        notes="Analyst-in-the-loop incremental XGBoost & Isolation Forest recalibration",
    )
    db.add(log)
    db.commit()

    return {
        "status": "retrained",
        "samples_incorporated": len(feedback_pairs),
        "confirmed_attacks": confirmed_cnt,
        "false_positives": fp_cnt,
        "xgboost_metrics": xgb_bench,
        "retrain_count": updated_report.get("retrain_count", 1),
        "benchmark_report": updated_report,
    }


@app.get("/api/metrics")
def get_metrics(db: Session = Depends(get_db)) -> Dict[str, Any]:
    inf, eng = _get_services()
    retrain_history = (
        db.query(RetrainLog).order_by(desc(RetrainLog.id)).limit(10).all()
    )
    return {
        **inf.benchmark_report,
        "live_stream": eng.get_status(),
        "retrain_history": [
            {
                "id": r.id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "samples_incorporated": r.samples_incorporated,
                "confirmed_attacks": r.confirmed_attacks,
                "false_positives": r.false_positives,
                "new_macro_f1": r.new_macro_f1,
                "new_accuracy": r.new_accuracy,
            }
            for r in retrain_history
        ],
    }


@app.websocket("/ws/traffic")
async def traffic_websocket(websocket: WebSocket) -> None:
    _, eng = _get_services()
    await websocket.accept()
    eng.clients.add(websocket)
    try:
        # Send initial snapshot so dashboard renders immediately
        await websocket.send_text(
            json.dumps(
                {
                    "type": "snapshot",
                    "recent_flows": list(eng.recent_flows)[:50],
                    "status": eng.get_status(),
                }
            )
        )
        while True:
            raw_msg = await websocket.receive_text()
            try:
                cmd = json.loads(raw_msg)
                if isinstance(cmd, dict) and cmd.get("type") == "control":
                    status = eng.apply_control(
                        action=cmd.get("action"),
                        speed=cmd.get("speed"),
                        scenario=cmd.get("scenario"),
                    )
                    await eng.broadcast({"type": "status_update", "status": status})
            except Exception:
                pass
    except WebSocketDisconnect:
        eng.clients.discard(websocket)
    except Exception:
        eng.clients.discard(websocket)
