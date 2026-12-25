"""Real-Time Inference Service & Controllable WebSocket Traffic Replay Engine."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set
import joblib
import numpy as np
import pandas as pd
from fastapi import WebSocket

from ..db.database import SessionLocal
from ..db.models import AlertRecord
from ..ml.explainer import DualXAIExplainer
from ..ml.mitigation import generate_mitigation_bundle
from ..ml.preprocessing import (
    ATTACK_CLASSES,
    FEATURE_METADATA,
    FlowPreprocessor,
    _sample_single_class_flow,
    generate_zero_day_novel_probe,
    sanitize_dataframe,
)
from ..ml.trainer import MODELS_DIR

SCENARIOS: List[str] = [
    "Mixed Realistic Traffic",
    "Normal Traffic",
    "DDoS Flood",
    "Stealth PortScan",
    "Brute Force Burst",
    "Zero-Day Novel Probe",
    "Custom CSV Replay",
]

SCENARIO_PORTS: Dict[str, List[int]] = {
    "BENIGN": [443, 80, 53, 8443],
    "DDoS": [80, 443, 8080],
    "PortScan": [22, 23, 80, 443, 3389, 8080, 3306],
    "BruteForce": [22, 21, 3389],
    "Botnet": [6667, 4444, 8080, 9001],
    "WebAttack": [80, 443, 8080],
    "Zero-Day Anomaly": [31337, 51820, 9443],
}


def _compute_severity(label: str, confidence: float, is_zero_day: bool) -> str:
    if is_zero_day or label == "Zero-Day Anomaly":
        return "CRITICAL"
    if label == "BENIGN":
        return "LOW"
    if label in {"DDoS", "Botnet"}:
        return "CRITICAL" if confidence >= 0.78 else "HIGH"
    if label in {"BruteForce", "WebAttack"}:
        return "HIGH"
    return "MEDIUM"


class InferenceService:
    """Thread-safe wrapper around loaded Tier-1/Tier-2 models and Dual-XAI explainers."""

    def __init__(self, models_dir: Path = MODELS_DIR) -> None:
        self.models_dir = models_dir
        self._lock = threading.RLock()
        self.confidence_threshold = 0.75
        self.xgb_model: Any = None
        self.lgbm_model: Any = None
        self.rf_model: Any = None
        self.iso_forest: Any = None
        self.preprocessor: Optional[FlowPreprocessor] = None
        self.explainer: Optional[DualXAIExplainer] = None
        self.benchmark_report: Dict[str, Any] = {}
        self.class_names: List[str] = list(ATTACK_CLASSES)
        self.reload_models()

    def reload_models(self) -> None:
        """Load persisted joblib models, preprocessor, and benchmark report into memory."""
        with self._lock:
            xgb_path = self.models_dir / "xgb_model.joblib"
            if not xgb_path.exists():
                raise FileNotFoundError(
                    f"Model artifacts not found in {self.models_dir}. Run `python train_pipeline.py` first."
                )

            self.xgb_model = joblib.load(xgb_path)
            self.lgbm_model = joblib.load(self.models_dir / "lgbm_model.joblib")
            self.rf_model = joblib.load(self.models_dir / "rf_model.joblib")
            self.iso_forest = joblib.load(self.models_dir / "isolation_forest.joblib")
            self.preprocessor = joblib.load(self.models_dir / "preprocessor.joblib")
            background_raw = np.load(self.models_dir / "background_raw.npy")

            self.class_names = list(self.preprocessor.label_encoder.classes_)
            self.explainer = DualXAIExplainer(
                model=self.xgb_model,
                preprocessor=self.preprocessor,
                background_raw=background_raw,
                class_names=self.class_names,
            )

            report_path = self.models_dir / "benchmark_report.json"
            if report_path.exists():
                with open(report_path, "r", encoding="utf-8") as f:
                    self.benchmark_report = json.load(f)
                self.confidence_threshold = float(
                    self.benchmark_report.get("confidence_threshold", 0.75)
                )

    def predict_flow(
        self,
        raw_features: Dict[str, float],
        src_ip: str = "192.168.10.42",
        dst_ip: str = "10.0.4.15",
        src_port: int = 52410,
        dst_port: Optional[int] = None,
        protocol: str = "TCP",
        scenario: str = "Interactive",
        include_lime: bool = False,
        confidence_threshold: Optional[float] = None,
        flow_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run Tier-1 XGBoost + Tier-2 Isolation Forest + Fast TreeSHAP (+ optional LIME)."""
        with self._lock:
            assert self.preprocessor is not None and self.explainer is not None
            thresh = confidence_threshold if confidence_threshold is not None else self.confidence_threshold

            t_start = time.perf_counter()
            X_scaled, clean_raw = self.preprocessor.transform_single(raw_features)

            probs = self.xgb_model.predict_proba(X_scaled)[0]
            top_idx = int(np.argmax(probs))
            tier1_label = self.class_names[top_idx]
            confidence = float(probs[top_idx])

            # Tier-2 Isolation Forest anomaly scoring (trained exclusively on BENIGN flows)
            iso_decision = float(self.iso_forest.decision_function(X_scaled)[0])
            iso_pred = int(self.iso_forest.predict(X_scaled)[0])  # -1 = anomaly, 1 = normal
            anomaly_score = float(np.clip(0.5 - iso_decision * 1.6, 0.0, 1.0))

            # Zero-Day trigger when Tier-1 confidence falls below threshold & Tier-2 flags anomaly
            is_zero_day = bool(
                (confidence < thresh and (iso_pred == -1 or anomaly_score >= 0.45))
                or (tier1_label == "BENIGN" and iso_pred == -1 and anomaly_score >= 0.72 and confidence < 0.85)
            )
            predicted_label = "Zero-Day Anomaly" if is_zero_day else tier1_label
            inference_ms = (time.perf_counter() - t_start) * 1000.0

            shap_result = self.explainer.explain_shap(
                X_scaled=X_scaled,
                raw_features=clean_raw,
                tier1_label=tier1_label,
                is_zero_day=is_zero_day,
                top_n=10,
            )

            lime_result = None
            if include_lime:
                lime_result = self.explainer.explain_lime(
                    raw_features=clean_raw,
                    tier1_label=tier1_label,
                    num_features=8,
                    num_samples=350,
                )

            resolved_dst_port = int(
                dst_port if dst_port is not None else clean_raw.get("Destination Port", 443)
            )
            mitigation = generate_mitigation_bundle(
                predicted_label=predicted_label,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=resolved_dst_port,
                protocol=protocol,
                confidence=confidence,
                is_zero_day=is_zero_day,
                top_shap=shap_result["attributions"],
                raw_features=clean_raw,
            )

            class_probs = {
                cls: round(float(probs[i]), 4) for i, cls in enumerate(self.class_names)
            }

            return {
                "flow_id": flow_id or f"flw-{uuid.uuid4().hex[:10]}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(src_port),
                "dst_port": resolved_dst_port,
                "protocol": protocol,
                "scenario": scenario,
                "predicted_label": predicted_label,
                "tier1_label": tier1_label,
                "confidence": round(confidence, 4),
                "anomaly_score": round(anomaly_score, 4),
                "is_zero_day": is_zero_day,
                "severity": _compute_severity(predicted_label, confidence, is_zero_day),
                "inference_ms": round(inference_ms, 3),
                "shap_latency_ms": shap_result["latency_ms"],
                "class_probabilities": class_probs,
                "features": clean_raw,
                "shap": shap_result,
                "lime": lime_result,
                "mitigation": mitigation,
            }

    def explain_lime_only(
        self,
        raw_features: Dict[str, float],
        tier1_label: Optional[str] = None,
        is_zero_day: bool = False,
    ) -> Dict[str, Any]:
        """Compute on-demand LIME + TreeSHAP comparison for an existing flow vector."""
        with self._lock:
            assert self.preprocessor is not None and self.explainer is not None
            X_scaled, clean_raw = self.preprocessor.transform_single(raw_features)
            probs = self.xgb_model.predict_proba(X_scaled)[0]
            top_idx = int(np.argmax(probs))
            resolved_label = tier1_label or self.class_names[top_idx]

            shap_res = self.explainer.explain_shap(
                X_scaled=X_scaled,
                raw_features=clean_raw,
                tier1_label=resolved_label,
                is_zero_day=is_zero_day,
                top_n=10,
            )
            lime_res = self.explainer.explain_lime(
                raw_features=clean_raw,
                tier1_label=resolved_label,
                num_features=8,
                num_samples=350,
            )
            return {
                "tier1_label": resolved_label,
                "confidence": round(float(probs[top_idx]), 4),
                "shap": shap_res,
                "lime": lime_res,
            }


class TrafficStreamEngine:
    """Async controllable network traffic replay & WebSocket broadcast manager."""

    def __init__(self, inference_service: InferenceService) -> None:
        self.inference = inference_service
        self.rng = np.random.default_rng(2026)

        self.state: str = "RUNNING"  # RUNNING | PAUSED | STOPPED
        self.speed: int = 1  # 1 | 2 | 5
        self.scenario: str = "Mixed Realistic Traffic"

        self.clients: Set[WebSocket] = set()
        self.recent_flows: Deque[Dict[str, Any]] = deque(maxlen=120)
        self.custom_queue: Deque[Dict[str, Any]] = deque()
        self.custom_filename: Optional[str] = None

        # Live telemetry KPIs
        self.flows_analyzed: int = 0
        self.malicious_count: int = 0
        self.zero_day_count: int = 0
        self.total_inference_ms: float = 0.0
        self.class_counts: Dict[str, int] = {c: 0 for c in [*ATTACK_CLASSES, "Zero-Day Anomaly"]}

        self._task: Optional[asyncio.Task[Any]] = None

    def start_background_loop(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run_loop())

    async def stop_background_loop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def get_status(self) -> Dict[str, Any]:
        avg_ms = (
            self.total_inference_ms / self.flows_analyzed if self.flows_analyzed > 0 else 0.0
        )
        malicious_ratio = (
            (self.malicious_count / self.flows_analyzed) * 100.0
            if self.flows_analyzed > 0
            else 0.0
        )
        return {
            "state": self.state,
            "speed": self.speed,
            "scenario": self.scenario,
            "available_scenarios": SCENARIOS,
            "custom_queue_remaining": len(self.custom_queue),
            "custom_filename": self.custom_filename,
            "kpis": {
                "flows_analyzed": self.flows_analyzed,
                "malicious_count": self.malicious_count,
                "malicious_ratio": round(malicious_ratio, 2),
                "active_threats": self.malicious_count,
                "zero_day_count": self.zero_day_count,
                "avg_inference_ms": round(avg_ms, 3),
            },
            "class_counts": self.class_counts,
        }

    def apply_control(
        self,
        action: Optional[str] = None,
        speed: Optional[int] = None,
        scenario: Optional[str] = None,
    ) -> Dict[str, Any]:
        if action:
            act = action.lower().strip()
            if act == "start":
                self.state = "RUNNING"
            elif act == "pause":
                self.state = "PAUSED"
            elif act == "stop":
                self.state = "STOPPED"
                self.recent_flows.clear()
                self.flows_analyzed = 0
                self.malicious_count = 0
                self.zero_day_count = 0
                self.total_inference_ms = 0.0
                self.class_counts = {c: 0 for c in [*ATTACK_CLASSES, "Zero-Day Anomaly"]}
        if speed in {1, 2, 5}:
            self.speed = int(speed)
        if scenario and scenario in SCENARIOS:
            self.scenario = scenario
        return self.get_status()

    def load_custom_csv(self, df: pd.DataFrame, filename: str) -> int:
        """Queue rows from an uploaded CIC-IDS2017 / UNSW-NB15 CSV for live replay."""
        cleaned = sanitize_dataframe(df)
        self.custom_queue.clear()
        self.custom_filename = filename
        max_rows = min(1000, len(cleaned))
        for _, row in cleaned.head(max_rows).iterrows():
            feat_dict: Dict[str, float] = {}
            for col in FEATURE_METADATA:
                val = row.get(col, np.nan)
                if pd.notna(val) and np.isfinite(val):
                    feat_dict[col] = float(val)
                else:
                    feat_dict[col] = float(FEATURE_METADATA[col]["default"])
            self.custom_queue.append(
                {
                    "features": feat_dict,
                    "src_ip": str(row.get("src_ip", "")) or self._random_ip(external=True),
                    "dst_ip": str(row.get("dst_ip", "")) or "10.0.4.15",
                    "protocol": str(row.get("protocol", "")) or "TCP",
                }
            )
        self.scenario = "Custom CSV Replay"
        self.state = "RUNNING"
        return len(self.custom_queue)

    def _random_ip(self, external: bool = True) -> str:
        if external:
            octets = [
                int(self.rng.choice([45, 91, 103, 172, 185, 198, 203])),
                int(self.rng.integers(1, 254)),
                int(self.rng.integers(1, 254)),
                int(self.rng.integers(2, 250)),
            ]
        else:
            octets = [10, 0, int(self.rng.integers(1, 12)), int(self.rng.integers(10, 240))]
        return ".".join(map(str, octets))

    def _sample_next_flow(self) -> Dict[str, Any]:
        if self.scenario == "Custom CSV Replay" and self.custom_queue:
            item = self.custom_queue.popleft()
            if not self.custom_queue:
                self.scenario = "Mixed Realistic Traffic"
            return {
                "features": item["features"],
                "src_ip": item["src_ip"],
                "dst_ip": item["dst_ip"],
                "src_port": int(self.rng.integers(1024, 65000)),
                "dst_port": int(item["features"].get("Destination Port", 443)),
                "protocol": item["protocol"],
            }

        if self.scenario == "Normal Traffic":
            target = "BENIGN"
        elif self.scenario == "DDoS Flood":
            target = str(self.rng.choice(["DDoS", "BENIGN"], p=[0.85, 0.15]))
        elif self.scenario == "Stealth PortScan":
            target = str(self.rng.choice(["PortScan", "BENIGN"], p=[0.8, 0.2]))
        elif self.scenario == "Brute Force Burst":
            target = str(self.rng.choice(["BruteForce", "BENIGN"], p=[0.8, 0.2]))
        elif self.scenario == "Zero-Day Novel Probe":
            target = str(self.rng.choice(["ZERO_DAY", "BENIGN"], p=[0.7, 0.3]))
        else:  # Mixed Realistic Traffic
            target = str(
                self.rng.choice(
                    ["BENIGN", "DDoS", "PortScan", "BruteForce", "Botnet", "WebAttack", "ZERO_DAY"],
                    p=[0.62, 0.11, 0.08, 0.06, 0.05, 0.04, 0.04],
                )
            )

        if target == "ZERO_DAY":
            feats = generate_zero_day_novel_probe(self.rng)
            is_ext = True
        else:
            feats = _sample_single_class_flow(target, self.rng)
            is_ext = target != "BENIGN"

        dst_port = int(feats.get("Destination Port", 443))
        protocol = "UDP" if dst_port == 53 else "TCP"
        return {
            "features": feats,
            "src_ip": self._random_ip(external=is_ext),
            "dst_ip": f"10.0.4.{int(self.rng.integers(10, 45))}",
            "src_port": int(self.rng.integers(1024, 65000)),
            "dst_port": dst_port,
            "protocol": protocol,
        }

    def _persist_alert_if_threat(self, flow_result: Dict[str, Any]) -> Optional[int]:
        if flow_result["predicted_label"] == "BENIGN" and not flow_result["is_zero_day"]:
            return None
        db = SessionLocal()
        try:
            rec = AlertRecord(
                flow_id=flow_result["flow_id"],
                src_ip=flow_result["src_ip"],
                dst_ip=flow_result["dst_ip"],
                src_port=flow_result["src_port"],
                dst_port=flow_result["dst_port"],
                protocol=flow_result["protocol"],
                scenario=flow_result.get("scenario"),
                predicted_label=flow_result["predicted_label"],
                tier1_label=flow_result["tier1_label"],
                confidence=flow_result["confidence"],
                anomaly_score=flow_result["anomaly_score"],
                is_zero_day=1 if flow_result["is_zero_day"] else 0,
                severity=flow_result["severity"],
                inference_ms=flow_result["inference_ms"],
                features_json=json.dumps(flow_result["features"]),
                shap_json=json.dumps(flow_result["shap"]),
                lime_json=json.dumps(flow_result["lime"]) if flow_result["lime"] else None,
                mitigation_json=json.dumps(flow_result["mitigation"]),
                narrative=flow_result["mitigation"]["narrative"],
                feedback_status="pending",
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)
            return rec.id
        except Exception:
            db.rollback()
            return None
        finally:
            db.close()

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        if not self.clients:
            return
        msg = json.dumps(payload)
        dead: List[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def _run_loop(self) -> None:
        while True:
            try:
                if self.state != "RUNNING":
                    await asyncio.sleep(0.35)
                    continue

                raw_sample = self._sample_next_flow()
                result = await asyncio.to_thread(
                    self.inference.predict_flow,
                    raw_features=raw_sample["features"],
                    src_ip=raw_sample["src_ip"],
                    dst_ip=raw_sample["dst_ip"],
                    src_port=raw_sample["src_port"],
                    dst_port=raw_sample["dst_port"],
                    protocol=raw_sample["protocol"],
                    scenario=self.scenario,
                    include_lime=False,
                )

                alert_id = await asyncio.to_thread(self._persist_alert_if_threat, result)
                if alert_id is not None:
                    result["alert_id"] = alert_id

                self.flows_analyzed += 1
                self.total_inference_ms += result["inference_ms"]
                lbl = result["predicted_label"]
                self.class_counts[lbl] = self.class_counts.get(lbl, 0) + 1
                if lbl != "BENIGN":
                    self.malicious_count += 1
                if result["is_zero_day"]:
                    self.zero_day_count += 1

                self.recent_flows.appendleft(result)

                await self.broadcast(
                    {
                        "type": "flow_event",
                        "flow": result,
                        "status": self.get_status(),
                    }
                )

                interval = 1.1 / max(1, self.speed)
                await asyncio.sleep(interval)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                await asyncio.sleep(0.75)
                print(f"[StreamEngine] Error in replay loop: {exc}")
