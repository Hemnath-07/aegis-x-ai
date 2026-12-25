"""SQLAlchemy ORM models for alerts, analyst feedback, and simulation logs."""

from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AlertRecord(Base):
    """Persisted intrusion / zero-day alert with dual-XAI attributions and analyst feedback."""

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)

    src_ip = Column(String(64), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False, default="TCP")
    scenario = Column(String(64), nullable=True)

    predicted_label = Column(String(64), nullable=False, index=True)
    tier1_label = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)
    anomaly_score = Column(Float, nullable=False)
    is_zero_day = Column(Integer, default=0, nullable=False)  # 1 = True, 0 = False
    severity = Column(String(16), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    inference_ms = Column(Float, nullable=False)

    features_json = Column(Text, nullable=False)
    shap_json = Column(Text, nullable=False)
    lime_json = Column(Text, nullable=True)
    mitigation_json = Column(Text, nullable=False)
    narrative = Column(Text, nullable=False)

    # Analyst feedback loop: pending | confirmed_attack | false_positive
    feedback_status = Column(String(32), default="pending", index=True, nullable=False)
    analyst_note = Column(Text, nullable=True)
    corrected_label = Column(String(64), nullable=True)
    feedback_at = Column(DateTime(timezone=True), nullable=True)
    used_for_retrain = Column(Integer, default=0, nullable=False)


class SimulationLog(Base):
    """Audit log of interactive What-If & adversarial perturbation runs."""

    __tablename__ = "simulation_logs"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    preset_name = Column(String(64), nullable=True)
    predicted_label = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)
    anomaly_score = Column(Float, nullable=False)
    is_zero_day = Column(Integer, default=0, nullable=False)
    features_json = Column(Text, nullable=False)
    shap_json = Column(Text, nullable=False)
    lime_json = Column(Text, nullable=True)


class RetrainLog(Base):
    """History of incremental model recalibrations triggered from analyst feedback."""

    __tablename__ = "retrain_logs"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    samples_incorporated = Column(Integer, nullable=False)
    confirmed_attacks = Column(Integer, nullable=False)
    false_positives = Column(Integer, nullable=False)
    new_macro_f1 = Column(Float, nullable=False)
    new_accuracy = Column(Float, nullable=False)
    notes = Column(Text, nullable=True)
