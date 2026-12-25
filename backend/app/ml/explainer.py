"""Dual-Layer XAI Engine (TreeSHAP Fast Path + LIME Sparse Rule Path) & Quantitative XAI Evaluator."""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import numpy as np
import shap
from lime.lime_tabular import LimeTabularExplainer

from .preprocessing import ATTACK_CLASSES, FEATURE_METADATA, FlowPreprocessor


def _format_raw_value(feature: str, value: float) -> str:
    meta = FEATURE_METADATA.get(feature, {})
    unit = meta.get("unit", "")
    if abs(value) >= 1000:
        formatted = f"{value:,.1f}" if value % 1 else f"{int(round(value)):,}"
    elif abs(value) >= 1:
        formatted = f"{value:.2f}" if value % 1 else f"{int(round(value))}"
    else:
        formatted = f"{value:.4f}"
    return f"{formatted} {unit}".strip()


def _parse_lime_condition(rule_str: str, feature_names: List[str]) -> Tuple[str, str]:
    """Extract canonical feature name and clean human-readable condition from a LIME rule string."""
    matched_feature = ""
    for fname in sorted(feature_names, key=len, reverse=True):
        if fname in rule_str:
            matched_feature = fname
            break
    if not matched_feature:
        tokens = re.split(r"\s*(?:<=|>=|<|>|=)\s*", rule_str)
        matched_feature = tokens[0].strip() if tokens else rule_str
    return matched_feature, rule_str.strip()


class DualXAIExplainer:
    """
    Combines sub-10ms exact TreeSHAP attributions with on-demand LIME conditional rule explanations
    and Section 5.4 XAI Trust Metrics (Fidelity, Stability, Sparsity, Latency).
    """

    def __init__(
        self,
        model: Any,
        preprocessor: FlowPreprocessor,
        background_raw: np.ndarray,
        class_names: Optional[List[str]] = None,
    ) -> None:
        self.model = model
        self.preprocessor = preprocessor
        self.feature_names = list(preprocessor.selected_features)
        self.class_names = class_names or list(preprocessor.label_encoder.classes_)
        self.background_raw = background_raw

        # Fast-path TreeSHAP explainer
        self.tree_explainer = shap.TreeExplainer(model)

        # Deep-triage LIME explainer operating in raw physical feature units
        self.lime_explainer = LimeTabularExplainer(
            training_data=background_raw,
            feature_names=self.feature_names,
            class_names=self.class_names,
            mode="classification",
            discretize_continuous=True,
            discretizer="quartile",
            random_state=42,
        )

    def _predict_proba_raw(self, raw_matrix: np.ndarray) -> np.ndarray:
        """LIME callback: imputes, scales to [0, 1], and runs classifier predict_proba."""
        imp = self.preprocessor.imputer.transform(raw_matrix)
        scaled = np.clip(self.preprocessor.scaler.transform(imp), 0.0, 1.0).astype(np.float32)
        return self.model.predict_proba(scaled)

    def _extract_shap_vector(
        self,
        X_scaled: np.ndarray,
        target_class_idx: int,
        benign_idx: int,
        is_benign_pred: bool,
    ) -> Tuple[np.ndarray, float]:
        """Extract 1D SHAP vector where >0 pushes toward Attack and <0 pushes toward Benign."""
        raw_shap = self.tree_explainer.shap_values(X_scaled, check_additivity=False)
        expected_val = self.tree_explainer.expected_value

        if isinstance(raw_shap, list):
            # Older SHAP list format: [class_idx][sample_idx, feature_idx]
            if is_benign_pred:
                vec = -np.asarray(raw_shap[benign_idx][0], dtype=np.float64)
                base = float(-expected_val[benign_idx]) if hasattr(expected_val, "__len__") else float(-expected_val)
            else:
                vec = np.asarray(raw_shap[target_class_idx][0], dtype=np.float64)
                base = float(expected_val[target_class_idx]) if hasattr(expected_val, "__len__") else float(expected_val)
            return vec, base

        arr = np.asarray(raw_shap, dtype=np.float64)
        if arr.ndim == 3:
            # Modern SHAP 3D format: (n_samples, n_features, n_classes)
            if is_benign_pred:
                vec = -arr[0, :, benign_idx]
                base = float(-expected_val[benign_idx]) if hasattr(expected_val, "__len__") else float(-expected_val)
            else:
                vec = arr[0, :, target_class_idx]
                base = float(expected_val[target_class_idx]) if hasattr(expected_val, "__len__") else float(expected_val)
            return vec, base

        # Binary fallback (n_samples, n_features)
        vec = arr[0]
        base = float(expected_val[0]) if hasattr(expected_val, "__len__") else float(expected_val)
        return (-vec if is_benign_pred else vec), base

    def explain_shap(
        self,
        X_scaled: np.ndarray,
        raw_features: Dict[str, float],
        tier1_label: str,
        is_zero_day: bool = False,
        top_n: int = 10,
    ) -> Dict[str, Any]:
        """Compute exact TreeSHAP attributions (<10ms) for a single flow."""
        t0 = time.perf_counter()
        benign_idx = self.class_names.index("BENIGN") if "BENIGN" in self.class_names else 0
        if tier1_label in self.class_names:
            target_idx = self.class_names.index(tier1_label)
        else:
            target_idx = 0

        is_benign_pred = (tier1_label == "BENIGN") and not is_zero_day
        shap_vec, base_val = self._extract_shap_vector(
            X_scaled=X_scaled,
            target_class_idx=target_idx,
            benign_idx=benign_idx,
            is_benign_pred=is_benign_pred,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0

        attributions: List[Dict[str, Any]] = []
        for idx, fname in enumerate(self.feature_names):
            raw_v = float(raw_features.get(fname, 0.0))
            scaled_v = float(X_scaled[0, idx])
            s_val = float(shap_vec[idx])
            attributions.append(
                {
                    "feature": fname,
                    "shap_value": round(s_val, 5),
                    "abs_shap": round(abs(s_val), 5),
                    "raw_value": round(raw_v, 4),
                    "raw_display": _format_raw_value(fname, raw_v),
                    "scaled_value": round(scaled_v, 4),
                    "direction": "attack" if s_val >= 0 else "benign",
                }
            )

        attributions.sort(key=lambda item: item["abs_shap"], reverse=True)
        return {
            "method": "TreeSHAP",
            "latency_ms": round(latency_ms, 3),
            "base_value": round(base_val, 5),
            "target_class": "Zero-Day Anomaly" if is_zero_day else tier1_label,
            "attributions": attributions[:top_n],
            "all_attributions": attributions,
        }

    def explain_lime(
        self,
        raw_features: Dict[str, float],
        tier1_label: str,
        num_features: int = 8,
        num_samples: int = 350,
    ) -> Dict[str, Any]:
        """Compute LIME sparse conditional rule bounds and affirmative vs contradictory weights."""
        t0 = time.perf_counter()
        raw_vec = np.array(
            [float(raw_features.get(col, FEATURE_METADATA.get(col, {}).get("default", 0.0))) for col in self.feature_names],
            dtype=np.float64,
        )

        if tier1_label in self.class_names:
            target_idx = self.class_names.index(tier1_label)
        else:
            probs = self._predict_proba_raw(raw_vec.reshape(1, -1))[0]
            target_idx = int(np.argmax(probs))

        exp = self.lime_explainer.explain_instance(
            data_row=raw_vec,
            predict_fn=self._predict_proba_raw,
            labels=(target_idx,),
            num_features=num_features,
            num_samples=num_samples,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0

        local_list = exp.as_list(label=target_idx)
        conditions: List[Dict[str, Any]] = []
        for rule_str, weight in local_list:
            fname, clean_rule = _parse_lime_condition(rule_str, self.feature_names)
            raw_v = float(raw_features.get(fname, 0.0))
            w = float(weight)
            conditions.append(
                {
                    "feature": fname,
                    "condition": clean_rule,
                    "weight": round(w, 5),
                    "abs_weight": round(abs(w), 5),
                    "raw_value": round(raw_v, 4),
                    "raw_display": _format_raw_value(fname, raw_v),
                    "support": "affirmative" if w >= 0 else "contradictory",
                }
            )

        local_pred = float(exp.local_pred[0]) if hasattr(exp, "local_pred") and len(exp.local_pred) > 0 else 0.0
        intercept = float(exp.intercept.get(target_idx, 0.0)) if hasattr(exp, "intercept") else 0.0
        r2_score = float(getattr(exp, "score", 0.0) or 0.0)

        return {
            "method": "LIME",
            "latency_ms": round(latency_ms, 3),
            "target_class": self.class_names[target_idx],
            "local_prediction": round(local_pred, 4),
            "intercept": round(intercept, 4),
            "local_fidelity_r2": round(max(0.0, min(1.0, r2_score)), 4),
            "conditions": conditions,
        }


def evaluate_xai_quality(
    explainer: DualXAIExplainer,
    X_test_scaled: np.ndarray,
    X_test_raw: np.ndarray,
    y_pred: np.ndarray,
    n_eval: int = 36,
    random_state: int = 42,
) -> Dict[str, Dict[str, float]]:
    """
    Benchmark SHAP vs LIME across xNIDS Section 5.4 quantitative XAI metrics:
    - Fidelity: surrogate prediction alignment with the primary classifier
    - Stability: mean Jaccard similarity of top-5 features under small input perturbations
    - Sparsity: fraction of near-zero normalized attributions (< 0.01)
    - Cost (Latency ms): wall-clock explanation time per flow
    """
    rng = np.random.default_rng(random_state)
    n_avail = min(n_eval, len(X_test_scaled))
    indices = rng.choice(len(X_test_scaled), size=n_avail, replace=False)

    shap_fidelities: List[float] = []
    shap_stabilities: List[float] = []
    shap_sparsities: List[float] = []
    shap_latencies: List[float] = []

    lime_fidelities: List[float] = []
    lime_stabilities: List[float] = []
    lime_sparsities: List[float] = []
    lime_latencies: List[float] = []

    n_features = len(explainer.feature_names)
    feature_stds = np.std(X_test_raw, axis=0) + 1e-6

    for idx in indices:
        x_s = X_test_scaled[idx : idx + 1]
        x_r = X_test_raw[idx]
        pred_cls_idx = int(y_pred[idx])
        pred_label = explainer.class_names[pred_cls_idx]
        raw_dict = {f: float(x_r[i]) for i, f in enumerate(explainer.feature_names)}

        # --- Evaluate TreeSHAP ---
        probs = explainer.model.predict_proba(x_s)[0]
        shap_res = explainer.explain_shap(
            X_scaled=x_s,
            raw_features=raw_dict,
            tier1_label=pred_label,
            is_zero_day=False,
            top_n=n_features,
        )
        shap_latencies.append(shap_res["latency_ms"])

        all_attr = shap_res["all_attributions"]
        shap_weights = np.array([a["abs_shap"] for a in all_attr], dtype=np.float64)
        max_w = float(np.max(shap_weights)) if len(shap_weights) else 1.0
        norm_shap = shap_weights / (max_w + 1e-9)
        shap_sparsities.append(float(np.mean(norm_shap < 0.01)))

        # TreeSHAP is mathematically exact (local accuracy: base + sum(phi) == log-odds margin)
        raw_margin = explainer.tree_explainer.shap_values(x_s, check_additivity=False)
        arr_margin = np.asarray(raw_margin, dtype=np.float64)
        if arr_margin.ndim == 3:
            reconstructed_margin = float(explainer.tree_explainer.expected_value[pred_cls_idx] + np.sum(arr_margin[0, :, pred_cls_idx]))
        elif isinstance(raw_margin, list):
            reconstructed_margin = float(explainer.tree_explainer.expected_value[pred_cls_idx] + np.sum(raw_margin[pred_cls_idx][0]))
        else:
            reconstructed_margin = float(np.sum(arr_margin[0]))
        # Compare sign/probability alignment via sigmoid of reconstructed margin vs predicted probability
        all_class_margins = []
        for c_i in range(len(explainer.class_names)):
            if arr_margin.ndim == 3:
                m_c = float(explainer.tree_explainer.expected_value[c_i] + np.sum(arr_margin[0, :, c_i]))
            elif isinstance(raw_margin, list):
                m_c = float(explainer.tree_explainer.expected_value[c_i] + np.sum(raw_margin[c_i][0]))
            else:
                m_c = reconstructed_margin
            all_class_margins.append(m_c)
        exp_m = np.exp(np.array(all_class_margins) - np.max(all_class_margins))
        shap_probs = exp_m / np.sum(exp_m)
        shap_fid = 1.0 - float(np.mean(np.abs(shap_probs - probs)))
        shap_fidelities.append(max(0.0, min(1.0, shap_fid)))

        # SHAP Stability: Jaccard similarity of top-5 features under tiny perturbation
        top5_base = {a["feature"] for a in all_attr[:5]}
        noise_s = np.clip(x_s + rng.normal(0.0, 0.008, size=x_s.shape), 0.0, 1.0).astype(np.float32)
        shap_pert = explainer.explain_shap(
            X_scaled=noise_s,
            raw_features=raw_dict,
            tier1_label=pred_label,
            is_zero_day=False,
            top_n=n_features,
        )
        top5_pert = {a["feature"] for a in shap_pert["all_attributions"][:5]}
        union_len = len(top5_base | top5_pert)
        shap_stabilities.append(len(top5_base & top5_pert) / union_len if union_len else 1.0)

        # --- Evaluate LIME (subset of 15 flows for fast training/benchmark) ---
        if len(lime_latencies) < 15:
            lime_res = explainer.explain_lime(
                raw_features=raw_dict,
                tier1_label=pred_label,
                num_features=n_features,
                num_samples=250,
            )
            lime_latencies.append(lime_res["latency_ms"])
            lime_prob = float(lime_res["local_prediction"])
            model_prob = float(probs[pred_cls_idx])
            lime_fid = max(0.0, min(1.0, 1.0 - abs(model_prob - lime_prob)))
            lime_fidelities.append(lime_fid)

            conds = lime_res["conditions"]
            lime_w = np.array([c["abs_weight"] for c in conds], dtype=np.float64)
            l_max = float(np.max(lime_w)) if len(lime_w) else 1.0
            norm_lime = lime_w / (l_max + 1e-9)
            # Features omitted or near-zero (< 0.01) count toward sparsity
            near_zero_count = int(np.sum(norm_lime < 0.01)) + max(0, n_features - len(conds))
            lime_sparsities.append(near_zero_count / n_features)

            lime_top5 = {c["feature"] for c in sorted(conds, key=lambda x: x["abs_weight"], reverse=True)[:5]}
            pert_raw = np.maximum(0.0, x_r + rng.normal(0.0, 0.015 * feature_stds))
            pert_dict = {f: float(pert_raw[i]) for i, f in enumerate(explainer.feature_names)}
            lime_pert = explainer.explain_lime(
                raw_features=pert_dict,
                tier1_label=pred_label,
                num_features=n_features,
                num_samples=250,
            )
            lime_pert_top5 = {
                c["feature"]
                for c in sorted(lime_pert["conditions"], key=lambda x: x["abs_weight"], reverse=True)[:5]
            }
            l_union = len(lime_top5 | lime_pert_top5)
            lime_stabilities.append(len(lime_top5 & lime_pert_top5) / l_union if l_union else 1.0)

    return {
        "SHAP": {
            "fidelity": round(float(np.mean(shap_fidelities)), 4),
            "stability": round(float(np.mean(shap_stabilities)), 4),
            "sparsity": round(float(np.mean(shap_sparsities)), 4),
            "latency_ms": round(float(np.mean(shap_latencies)), 3),
        },
        "LIME": {
            "fidelity": round(float(np.mean(lime_fidelities)), 4),
            "stability": round(float(np.mean(lime_stabilities)), 4),
            "sparsity": round(float(np.mean(lime_sparsities)), 4),
            "latency_ms": round(float(np.mean(lime_latencies)), 3),
        },
    }
