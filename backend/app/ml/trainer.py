"""Model training, Tier-1/Tier-2 benchmarking, incremental feedback retraining, and artifact persistence."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from .explainer import DualXAIExplainer, evaluate_xai_quality
from .preprocessing import ATTACK_CLASSES, FlowPreprocessor, generate_synthetic_flows

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"


def _compute_fpr(y_true: np.ndarray, y_pred: np.ndarray, benign_idx: int) -> float:
    """Compute False Positive Rate: Benign flows misclassified as any attack class."""
    benign_mask = y_true == benign_idx
    if not np.any(benign_mask):
        return 0.0
    fp = np.sum((y_pred != benign_idx) & benign_mask)
    return float(fp / np.sum(benign_mask))


def _benchmark_classifier(
    name: str,
    clf: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    benign_idx: int,
) -> Dict[str, Any]:
    """Evaluate accuracy, macro-F1, recall, FPR, and single-flow inference latency."""
    y_pred = clf.predict(X_test)

    # Measure single-flow inference latency over 200 samples
    n_bench = min(200, len(X_test))
    t0 = time.perf_counter()
    for i in range(n_bench):
        clf.predict_proba(X_test[i : i + 1])
    avg_inf_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, n_bench)

    return {
        "model": name,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "fpr": round(_compute_fpr(y_test, y_pred, benign_idx), 4),
        "inference_ms": round(avg_inf_ms, 3),
    }


def train_and_save_all(
    dataset_path: Optional[str] = None,
    n_synthetic: int = 12000,
    models_dir: Path = MODELS_DIR,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Train Tier-1 classifiers, Tier-2 Isolation Forest, evaluate XAI metrics, and persist artifacts."""
    models_dir.mkdir(parents=True, exist_ok=True)

    if dataset_path:
        raw_df = pd.read_csv(dataset_path)
        label_col = "Label" if "Label" in raw_df.columns else "label"
        if label_col not in raw_df.columns:
            # Handle CIC-IDS2017 leading space header
            stripped = {c.strip(): c for c in raw_df.columns}
            if "Label" in stripped:
                raw_df = raw_df.rename(columns={stripped["Label"]: "Label"})
                label_col = "Label"
            elif "attack_cat" in stripped:
                raw_df = raw_df.rename(columns={stripped["attack_cat"]: "Label"})
                label_col = "Label"
        data_source = Path(dataset_path).name
    else:
        raw_df = generate_synthetic_flows(n_samples=n_synthetic, random_state=random_state)
        label_col = "Label"
        data_source = "CIC-IDS2017 / UNSW-NB15 Aligned Generator"

    preprocessor, X_scaled, y = FlowPreprocessor.fit_transform(raw_df, label_col=label_col, top_k=20)
    class_names = list(preprocessor.label_encoder.classes_)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0

    # Keep aligned raw matrix for LIME physical-unit discretizer
    raw_selected_df = raw_df[preprocessor.selected_features].copy()
    raw_selected_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    X_raw_imputed = preprocessor.imputer.transform(raw_selected_df.values)

    indices = np.arange(len(X_scaled))
    train_idx, test_idx = train_test_split(
        indices, test_size=0.2, stratify=y, random_state=random_state
    )

    X_train, X_test = X_scaled[train_idx], X_scaled[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    X_train_raw, X_test_raw = X_raw_imputed[train_idx], X_raw_imputed[test_idx]

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)

    # 1. XGBoost (Primary classifier matching xNIDS base paper)
    xgb_model = XGBClassifier(
        n_estimators=140,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="multi:softprob",
        num_class=len(class_names),
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=1,
        random_state=random_state,
    )
    xgb_model.fit(X_train, y_train, sample_weight=sample_weights)

    # 2. LightGBM
    lgbm_model = LGBMClassifier(
        n_estimators=140,
        max_depth=7,
        learning_rate=0.1,
        num_leaves=31,
        class_weight="balanced",
        n_jobs=1,
        random_state=random_state,
        verbose=-1,
    )
    lgbm_model.fit(X_train, y_train)

    # 3. Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=120,
        max_depth=14,
        class_weight="balanced",
        n_jobs=1,
        random_state=random_state,
    )
    rf_model.fit(X_train, y_train)

    # 4. Tier-2 Zero-Day Guard: Isolation Forest trained ONLY on BENIGN flows
    X_benign_train = X_train[y_train == benign_idx]
    iso_forest = IsolationForest(
        n_estimators=150,
        contamination=0.03,
        max_samples=min(2048, len(X_benign_train)),
        random_state=random_state,
        n_jobs=1,
    )
    iso_forest.fit(X_benign_train)

    # Benchmark all Tier-1 classifiers
    model_benchmarks = [
        _benchmark_classifier("XGBoost", xgb_model, X_test, y_test, benign_idx),
        _benchmark_classifier("LightGBM", lgbm_model, X_test, y_test, benign_idx),
        _benchmark_classifier("Random Forest", rf_model, X_test, y_test, benign_idx),
    ]

    xgb_pred = xgb_model.predict(X_test)
    cm = confusion_matrix(y_test, xgb_pred, labels=list(range(len(class_names))))

    # Stratified raw background (600 flows) for fast LIME initialization
    bg_count = min(600, len(X_train_raw))
    bg_rng = np.random.default_rng(random_state)
    bg_sel = bg_rng.choice(len(X_train_raw), size=bg_count, replace=False)
    background_raw = X_train_raw[bg_sel]

    # Dual-XAI Quality Evaluation (Section 5.4: Fidelity, Stability, Sparsity, Cost)
    explainer = DualXAIExplainer(
        model=xgb_model,
        preprocessor=preprocessor,
        background_raw=background_raw,
        class_names=class_names,
    )
    xai_quality = evaluate_xai_quality(
        explainer=explainer,
        X_test_scaled=X_test,
        X_test_raw=X_test_raw,
        y_pred=xgb_pred,
        n_eval=24,
        random_state=random_state,
    )

    # Global Top-15 Feature Importance via TreeSHAP mean(|SHAP|) over 300 test flows
    sample_n = min(300, len(X_test))
    raw_shap_global = explainer.tree_explainer.shap_values(X_test[:sample_n], check_additivity=False)
    if isinstance(raw_shap_global, list):
        # Average |SHAP| across classes and samples
        stacked = np.stack([np.abs(s) for s in raw_shap_global], axis=0)
        mean_abs = np.mean(stacked, axis=(0, 1))
    else:
        arr_g = np.abs(np.asarray(raw_shap_global, dtype=np.float64))
        mean_abs = np.mean(arr_g, axis=(0, 2)) if arr_g.ndim == 3 else np.mean(arr_g, axis=0)

    xgb_gains = np.asarray(xgb_model.feature_importances_, dtype=np.float64)
    global_importance = []
    for i, fname in enumerate(preprocessor.selected_features):
        global_importance.append(
            {
                "feature": fname,
                "mean_abs_shap": round(float(mean_abs[i]), 5),
                "xgb_gain": round(float(xgb_gains[i]), 5),
            }
        )
    global_importance.sort(key=lambda d: d["mean_abs_shap"], reverse=True)

    # Class distribution summary
    unique_cls, cls_counts = np.unique(y, return_counts=True)
    class_distribution = {
        class_names[int(c)]: int(cnt) for c, cnt in zip(unique_cls, cls_counts)
    }

    report: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_source": data_source,
        "total_samples": int(len(X_scaled)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "active_model": "XGBoost",
        "zero_day_model": "IsolationForest (Benign-Only)",
        "confidence_threshold": 0.75,
        "selected_features": preprocessor.selected_features,
        "removed_low_variance_features": preprocessor.removed_low_variance,
        "class_names": class_names,
        "class_distribution": class_distribution,
        "model_benchmarks": model_benchmarks,
        "xai_comparison": xai_quality,
        "global_feature_importance": global_importance[:15],
        "confusion_matrix": {
            "labels": class_names,
            "matrix": cm.tolist(),
        },
        "retrain_count": 0,
    }

    # Save all artifacts
    joblib.dump(xgb_model, models_dir / "xgb_model.joblib")
    joblib.dump(lgbm_model, models_dir / "lgbm_model.joblib")
    joblib.dump(rf_model, models_dir / "rf_model.joblib")
    joblib.dump(iso_forest, models_dir / "isolation_forest.joblib")
    joblib.dump(preprocessor, models_dir / "preprocessor.joblib")
    np.save(models_dir / "background_raw.npy", background_raw)
    np.save(models_dir / "train_X.npy", X_train)
    np.save(models_dir / "train_y.npy", y_train)
    np.save(models_dir / "test_X.npy", X_test)
    np.save(models_dir / "test_y.npy", y_test)
    np.save(models_dir / "test_X_raw.npy", X_test_raw)

    with open(models_dir / "benchmark_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


def retrain_with_feedback(
    feedback_rows: List[Tuple[Dict[str, float], str]],
    models_dir: Path = MODELS_DIR,
) -> Dict[str, Any]:
    """
    Incorporate analyst-validated feedback samples (confirmed_attack / false_positive)
    to recalibrate XGBoost and benign Isolation Forest, then refresh benchmark_report.json.
    """
    preprocessor: FlowPreprocessor = joblib.load(models_dir / "preprocessor.joblib")
    X_train = np.load(models_dir / "train_X.npy")
    y_train = np.load(models_dir / "train_y.npy")
    X_test = np.load(models_dir / "test_X.npy")
    y_test = np.load(models_dir / "test_y.npy")
    X_test_raw = np.load(models_dir / "test_X_raw.npy")
    background_raw = np.load(models_dir / "background_raw.npy")

    with open(models_dir / "benchmark_report.json", "r", encoding="utf-8") as f:
        report = json.load(f)

    class_names = list(preprocessor.label_encoder.classes_)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0

    fb_X_list: List[np.ndarray] = []
    fb_y_list: List[int] = []
    for feat_dict, target_label in feedback_rows:
        lbl = target_label if target_label in class_names else "BENIGN"
        scaled_row, _ = preprocessor.transform_single(feat_dict)
        fb_X_list.append(scaled_row[0])
        fb_y_list.append(int(preprocessor.label_encoder.transform([lbl])[0]))

    if fb_X_list:
        fb_X = np.vstack(fb_X_list)
        fb_y = np.array(fb_y_list, dtype=y_train.dtype)
        # Repeat feedback samples slightly (x4) for strong local recalibration
        X_aug = np.vstack([X_train, np.repeat(fb_X, 4, axis=0)])
        y_aug = np.concatenate([y_train, np.repeat(fb_y, 4)])
    else:
        X_aug, y_aug = X_train, y_train

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_aug)

    xgb_model = XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.09,
        subsample=0.85,
        colsample_bytree=0.85,
        objective="multi:softprob",
        num_class=len(class_names),
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=1,
        random_state=42,
    )
    xgb_model.fit(X_aug, y_aug, sample_weight=sample_weights)

    X_benign_aug = X_aug[y_aug == benign_idx]
    iso_forest = IsolationForest(
        n_estimators=150,
        contamination=0.03,
        max_samples=min(2048, len(X_benign_aug)),
        random_state=42,
        n_jobs=1,
    )
    iso_forest.fit(X_benign_aug)

    xgb_bench = _benchmark_classifier("XGBoost", xgb_model, X_test, y_test, benign_idx)
    xgb_pred = xgb_model.predict(X_test)
    cm = confusion_matrix(y_test, xgb_pred, labels=list(range(len(class_names))))

    # Update report benchmarks & global SHAP importance
    updated_benchmarks = []
    for entry in report.get("model_benchmarks", []):
        if entry["model"] == "XGBoost":
            updated_benchmarks.append(xgb_bench)
        else:
            updated_benchmarks.append(entry)
    report["model_benchmarks"] = updated_benchmarks
    report["confusion_matrix"] = {"labels": class_names, "matrix": cm.tolist()}
    report["retrain_count"] = int(report.get("retrain_count", 0)) + 1
    report["last_retrained_at"] = datetime.now(timezone.utc).isoformat()
    report["feedback_samples_incorporated"] = int(report.get("feedback_samples_incorporated", 0)) + len(feedback_rows)

    explainer = DualXAIExplainer(
        model=xgb_model,
        preprocessor=preprocessor,
        background_raw=background_raw,
        class_names=class_names,
    )
    sample_n = min(300, len(X_test))
    raw_shap_global = explainer.tree_explainer.shap_values(X_test[:sample_n], check_additivity=False)
    if isinstance(raw_shap_global, list):
        mean_abs = np.mean(np.stack([np.abs(s) for s in raw_shap_global], axis=0), axis=(0, 1))
    else:
        arr_g = np.abs(np.asarray(raw_shap_global, dtype=np.float64))
        mean_abs = np.mean(arr_g, axis=(0, 2)) if arr_g.ndim == 3 else np.mean(arr_g, axis=0)

    xgb_gains = np.asarray(xgb_model.feature_importances_, dtype=np.float64)
    global_importance = [
        {
            "feature": fname,
            "mean_abs_shap": round(float(mean_abs[i]), 5),
            "xgb_gain": round(float(xgb_gains[i]), 5),
        }
        for i, fname in enumerate(preprocessor.selected_features)
    ]
    global_importance.sort(key=lambda d: d["mean_abs_shap"], reverse=True)
    report["global_feature_importance"] = global_importance[:15]

    joblib.dump(xgb_model, models_dir / "xgb_model.joblib")
    joblib.dump(iso_forest, models_dir / "isolation_forest.joblib")
    np.save(models_dir / "train_X.npy", X_aug)
    np.save(models_dir / "train_y.npy", y_aug)
    with open(models_dir / "benchmark_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report
