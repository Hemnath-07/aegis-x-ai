"""Preprocessing, sanitization, scaling, and CIC-IDS2017/UNSW-NB15 schema alignment."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.feature_selection import SelectKBest, VarianceThreshold, mutual_info_classif
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import LabelEncoder, MinMaxScaler

ATTACK_CLASSES: List[str] = [
    "BENIGN",
    "DDoS",
    "PortScan",
    "BruteForce",
    "Botnet",
    "WebAttack",
]

# Top-20 high-signal flow features aligned to CIC-IDS2017 / UNSW-NB15
TOP_20_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "RST Flag Count",
    "Init_Win_bytes_forward",
    "Active Mean",
]

# Near-zero variance auxiliary columns included in raw training data to validate VarianceThreshold (< 0.001)
RAW_AUX_FEATURES: List[str] = [
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "CWE Flag Count",
    "ECE Flag Count",
]

ALL_RAW_FEATURES: List[str] = TOP_20_FEATURES + RAW_AUX_FEATURES

FEATURE_METADATA: Dict[str, Dict[str, Any]] = {
    "Destination Port": {"unit": "port", "min": 0.0, "max": 65535.0, "step": 1.0, "default": 443.0, "description": "Target TCP/UDP service port"},
    "Flow Duration": {"unit": "us", "min": 1.0, "max": 120000000.0, "step": 100.0, "default": 240000.0, "description": "Total flow duration in microseconds"},
    "Total Fwd Packets": {"unit": "pkts", "min": 1.0, "max": 5000.0, "step": 1.0, "default": 12.0, "description": "Packets sent in forward direction"},
    "Total Backward Packets": {"unit": "pkts", "min": 0.0, "max": 5000.0, "step": 1.0, "default": 10.0, "description": "Packets sent in backward direction"},
    "Total Length of Fwd Packets": {"unit": "bytes", "min": 0.0, "max": 1500000.0, "step": 64.0, "default": 3200.0, "description": "Total payload bytes in forward packets"},
    "Fwd Packet Length Max": {"unit": "bytes", "min": 0.0, "max": 1500.0, "step": 10.0, "default": 580.0, "description": "Maximum forward packet payload size"},
    "Fwd Packet Length Mean": {"unit": "bytes", "min": 0.0, "max": 1500.0, "step": 5.0, "default": 266.0, "description": "Mean forward packet payload size"},
    "Bwd Packet Length Max": {"unit": "bytes", "min": 0.0, "max": 1500.0, "step": 10.0, "default": 1120.0, "description": "Maximum backward packet payload size"},
    "Bwd Packet Length Mean": {"unit": "bytes", "min": 0.0, "max": 1500.0, "step": 5.0, "default": 480.0, "description": "Mean backward packet payload size"},
    "Flow Bytes/s": {"unit": "B/s", "min": 0.0, "max": 5000000.0, "step": 500.0, "default": 42000.0, "description": "Flow throughput in bytes per second"},
    "Flow Packets/s": {"unit": "pkt/s", "min": 0.0, "max": 250000.0, "step": 50.0, "default": 110.0, "description": "Flow packet rate per second"},
    "Flow IAT Mean": {"unit": "ms", "min": 0.0001, "max": 10000.0, "step": 0.5, "default": 24.0, "description": "Mean inter-arrival time between packets"},
    "Flow IAT Std": {"unit": "ms", "min": 0.0, "max": 10000.0, "step": 0.5, "default": 12.0, "description": "Standard deviation of inter-arrival times"},
    "Fwd IAT Mean": {"unit": "ms", "min": 0.0001, "max": 10000.0, "step": 0.5, "default": 28.0, "description": "Mean inter-arrival time of forward packets"},
    "SYN Flag Count": {"unit": "count", "min": 0.0, "max": 500.0, "step": 1.0, "default": 1.0, "description": "Number of TCP SYN flags observed"},
    "ACK Flag Count": {"unit": "count", "min": 0.0, "max": 5000.0, "step": 1.0, "default": 18.0, "description": "Number of TCP ACK flags observed"},
    "PSH Flag Count": {"unit": "count", "min": 0.0, "max": 500.0, "step": 1.0, "default": 4.0, "description": "Number of TCP PSH flags observed"},
    "RST Flag Count": {"unit": "count", "min": 0.0, "max": 200.0, "step": 1.0, "default": 0.0, "description": "Number of TCP RST flags observed"},
    "Init_Win_bytes_forward": {"unit": "bytes", "min": 0.0, "max": 65535.0, "step": 64.0, "default": 29200.0, "description": "Initial TCP window size in forward direction"},
    "Active Mean": {"unit": "ms", "min": 0.0, "max": 5000.0, "step": 1.0, "default": 45.0, "description": "Mean duration flow remained active"},
}

# Canonical label mapping for real CIC-IDS2017 & UNSW-NB15 CSV uploads
LABEL_SYNONYMS: Dict[str, str] = {
    "benign": "BENIGN",
    "normal": "BENIGN",
    "ddos": "DDoS",
    "dos hulk": "DDoS",
    "dos goldeneye": "DDoS",
    "dos slowloris": "DDoS",
    "dos slowhttptest": "DDoS",
    "dos": "DDoS",
    "portscan": "PortScan",
    "port scan": "PortScan",
    "reconnaissance": "PortScan",
    "analysis": "PortScan",
    "ftp-patator": "BruteForce",
    "ssh-patator": "BruteForce",
    "bruteforce": "BruteForce",
    "brute force": "BruteForce",
    "bot": "Botnet",
    "botnet": "Botnet",
    "backdoor": "Botnet",
    "worms": "Botnet",
    "webattack": "WebAttack",
    "web attack": "WebAttack",
    "web attack - brute force": "WebAttack",
    "web attack - xss": "WebAttack",
    "web attack - sql injection": "WebAttack",
    "exploits": "WebAttack",
    "fuzzers": "WebAttack",
    "infiltration": "WebAttack",
}

# Column aliases (UNSW-NB15 / abbreviated CSV headers -> CIC-IDS2017 canonical names)
COLUMN_ALIASES: Dict[str, str] = {
    "dport": "Destination Port",
    "dst_port": "Destination Port",
    "dur": "Flow Duration",
    "spkts": "Total Fwd Packets",
    "dpkts": "Total Backward Packets",
    "sbytes": "Total Length of Fwd Packets",
    "smean": "Fwd Packet Length Mean",
    "dmean": "Bwd Packet Length Mean",
    "rate": "Flow Packets/s",
    "sinpkt": "Fwd IAT Mean",
    "swin": "Init_Win_bytes_forward",
}


def normalize_label(raw_label: Any) -> str:
    """Map raw CIC-IDS2017 / UNSW-NB15 label strings into canonical AegisXAI classes."""
    s = str(raw_label).strip()
    key = s.lower().replace("\u2013", "-").replace("\ufffd", "-")
    if key in LABEL_SYNONYMS:
        return LABEL_SYNONYMS[key]
    for pattern, canonical in LABEL_SYNONYMS.items():
        if pattern in key:
            return canonical
    if s in ATTACK_CLASSES:
        return s
    return "WebAttack"


def sanitize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace from headers, align aliases, and replace Inf/NaN values."""
    cleaned = df.copy()
    cleaned.columns = [str(c).strip() for c in cleaned.columns]

    rename_map: Dict[str, str] = {}
    for col in cleaned.columns:
        low = col.lower()
        if col not in ALL_RAW_FEATURES and low in COLUMN_ALIASES:
            target = COLUMN_ALIASES[low]
            if target not in cleaned.columns:
                rename_map[col] = target
    if rename_map:
        cleaned = cleaned.rename(columns=rename_map)

    for col in cleaned.columns:
        if col.lower() not in {"label", "attack_cat", "src_ip", "dst_ip", "protocol", "scenario"}:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")

    cleaned.replace([np.inf, -np.inf], np.nan, inplace=True)
    return cleaned


@dataclass
class FlowPreprocessor:
    """End-to-end stateful preprocessor matching xNIDS Section 4.2."""

    imputer: SimpleImputer
    scaler: MinMaxScaler
    variance_filter: VarianceThreshold
    selector: Optional[SelectKBest]
    label_encoder: LabelEncoder
    raw_features: List[str]
    selected_features: List[str]
    removed_low_variance: List[str]

    @classmethod
    def fit_transform(
        cls,
        df: pd.DataFrame,
        label_col: str = "Label",
        top_k: int = 20,
        variance_threshold: float = 0.001,
    ) -> Tuple["FlowPreprocessor", np.ndarray, np.ndarray]:
        """Fit imputer, MinMaxScaler [0,1], VarianceThreshold (<0.001), and top-k selection."""
        clean_df = sanitize_dataframe(df)
        if label_col not in clean_df.columns:
            raise ValueError(f"Missing target column '{label_col}' in training dataframe.")

        y_raw = clean_df[label_col].apply(normalize_label).values
        label_encoder = LabelEncoder()
        label_encoder.fit(ATTACK_CLASSES)
        y = label_encoder.transform(y_raw)

        candidate_cols = [c for c in ALL_RAW_FEATURES if c in clean_df.columns]
        if len(candidate_cols) < 10:
            numeric_cols = [
                c for c in clean_df.select_dtypes(include=[np.number]).columns if c != label_col
            ]
            candidate_cols = numeric_cols

        X_df = clean_df[candidate_cols].copy()
        for col in candidate_cols:
            if X_df[col].isna().all():
                X_df[col] = 0.0

        imputer = SimpleImputer(strategy="median")
        X_imputed = imputer.fit_transform(X_df.values)

        scaler = MinMaxScaler(feature_range=(0.0, 1.0))
        X_scaled = scaler.fit_transform(X_imputed)

        # Variance thresholding on MinMax [0, 1] scaled features (< 0.001)
        variance_filter = VarianceThreshold(threshold=variance_threshold)
        X_var = variance_filter.fit_transform(X_scaled)
        kept_mask = variance_filter.get_support()
        kept_features = [f for f, keep in zip(candidate_cols, kept_mask) if keep]
        removed_low_variance = [f for f, keep in zip(candidate_cols, kept_mask) if not keep]

        # Top-K feature selection via mutual information
        k_actual = min(top_k, len(kept_features))
        selector: Optional[SelectKBest] = None
        if len(kept_features) > k_actual:
            selector = SelectKBest(score_func=mutual_info_classif, k=k_actual)
            X_selected = selector.fit_transform(X_var, y)
            sel_mask = selector.get_support()
            selected_features = [f for f, keep in zip(kept_features, sel_mask) if keep]
        else:
            X_selected = X_var
            selected_features = kept_features

        # Build dedicated final scaler aligned to selected_features for fast single-flow inference
        final_imputer = SimpleImputer(strategy="median")
        final_X_imp = final_imputer.fit_transform(clean_df[selected_features].values)
        final_scaler = MinMaxScaler(feature_range=(0.0, 1.0))
        X_final = final_scaler.fit_transform(final_X_imp)

        instance = cls(
            imputer=final_imputer,
            scaler=final_scaler,
            variance_filter=variance_filter,
            selector=selector,
            label_encoder=label_encoder,
            raw_features=candidate_cols,
            selected_features=selected_features,
            removed_low_variance=removed_low_variance,
        )
        return instance, X_final.astype(np.float32), y

    def transform_dataframe(self, df: pd.DataFrame) -> Tuple[np.ndarray, pd.DataFrame]:
        """Sanitize, align, impute, and Min-Max scale an inference dataframe."""
        clean_df = sanitize_dataframe(df)
        aligned = pd.DataFrame(index=clean_df.index)
        for col in self.selected_features:
            if col in clean_df.columns:
                aligned[col] = clean_df[col]
            else:
                aligned[col] = FEATURE_METADATA.get(col, {}).get("default", 0.0)

        X_imp = self.imputer.transform(aligned.values)
        X_scaled = self.scaler.transform(X_imp)
        X_clipped = np.clip(X_scaled, 0.0, 1.0).astype(np.float32)
        return X_clipped, aligned

    def transform_single(self, feature_dict: Dict[str, float]) -> Tuple[np.ndarray, Dict[str, float]]:
        """Transform a single flow feature dictionary into a [1, D] Min-Max scaled array."""
        ordered: Dict[str, float] = {}
        for col in self.selected_features:
            raw_val = feature_dict.get(col, FEATURE_METADATA.get(col, {}).get("default", 0.0))
            try:
                val = float(raw_val)
            except (TypeError, ValueError):
                val = float(FEATURE_METADATA.get(col, {}).get("default", 0.0))
            if not np.isfinite(val):
                val = float(FEATURE_METADATA.get(col, {}).get("default", 0.0))
            ordered[col] = val

        row = np.array([[ordered[col] for col in self.selected_features]], dtype=np.float64)
        row_imp = self.imputer.transform(row)
        row_scaled = np.clip(self.scaler.transform(row_imp), 0.0, 1.0).astype(np.float32)
        return row_scaled, ordered


def generate_synthetic_flows(
    n_samples: int = 12000,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Generate realistic CIC-IDS2017 / UNSW-NB15 aligned multi-class network flows.
    Includes realistic class imbalance and overlapping boundary cases to benchmark
    XGBoost, LightGBM, Random Forest, and Isolation Forest faithfully.
    """
    rng = np.random.default_rng(random_state)

    class_proportions = {
        "BENIGN": 0.42,
        "DDoS": 0.18,
        "PortScan": 0.14,
        "BruteForce": 0.10,
        "Botnet": 0.08,
        "WebAttack": 0.08,
    }

    rows: List[Dict[str, Any]] = []
    for label, prop in class_proportions.items():
        count = max(100, int(round(n_samples * prop)))
        for _ in range(count):
            rows.append(_sample_single_class_flow(label, rng))

    df = pd.DataFrame(rows)
    # Inject ~2.5% realistic boundary overlap / flow jitter so classifiers show distinct benchmark tradeoffs
    jitter_mask = rng.random(len(df)) < 0.025
    if np.any(jitter_mask):
        num_cols = [c for c in TOP_20_FEATURES if c != "Destination Port"]
        for col in num_cols:
            col_std = float(df[col].std()) + 1e-6
            df.loc[jitter_mask, col] = np.maximum(
                0.0, df.loc[jitter_mask, col] + rng.normal(0.0, 0.45 * col_std, size=int(np.sum(jitter_mask)))
            )
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    return df


def _sample_single_class_flow(label: str, rng: np.random.Generator) -> Dict[str, Any]:
    """Sample one realistic flow vector for a given attack class or benign baseline."""
    if label == "BENIGN":
        dst_port = int(rng.choice([80, 443, 53, 8443, 22, 5432, 3306], p=[0.28, 0.44, 0.12, 0.06, 0.04, 0.03, 0.03]))
        flow_dur = float(rng.lognormal(mean=12.1, sigma=1.1))
        fwd_pkts = float(rng.integers(5, 42))
        bwd_pkts = float(max(2, int(fwd_pkts * rng.uniform(0.7, 1.5))))
        fwd_max = float(rng.normal(540, 180))
        fwd_mean = float(fwd_max * rng.uniform(0.35, 0.72))
        bwd_max = float(rng.normal(1080, 260))
        bwd_mean = float(bwd_max * rng.uniform(0.4, 0.78))
        flow_pkts_s = float(rng.lognormal(mean=4.3, sigma=0.8))
        flow_iat_mean = float(rng.uniform(8.0, 140.0))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.25, 0.7))
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.8, 1.4))
        syn_cnt = float(rng.choice([0, 1, 2], p=[0.2, 0.75, 0.05]))
        ack_cnt = float(max(1, int((fwd_pkts + bwd_pkts) * rng.uniform(0.65, 0.95))))
        psh_cnt = float(rng.integers(1, 10))
        rst_cnt = float(rng.choice([0, 1], p=[0.94, 0.06]))
        init_win = float(rng.choice([8192, 29200, 64240, 65535], p=[0.15, 0.4, 0.3, 0.15]))
        active_mean = float(rng.uniform(20.0, 220.0))

    elif label == "DDoS":
        dst_port = int(rng.choice([80, 443, 53, 8080], p=[0.5, 0.3, 0.1, 0.1]))
        flow_dur = float(rng.lognormal(mean=9.4, sigma=0.9))
        fwd_pkts = float(rng.integers(80, 1800))
        bwd_pkts = float(rng.integers(0, 14))
        fwd_max = float(rng.normal(1410, 95))
        fwd_mean = float(fwd_max * rng.uniform(0.75, 0.98))
        bwd_max = float(rng.uniform(0, 160))
        bwd_mean = float(bwd_max * rng.uniform(0.3, 0.7))
        flow_pkts_s = float(rng.uniform(18000, 185000))
        flow_iat_mean = float(rng.uniform(0.0005, 0.08))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.05, 0.35))
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.9, 1.15))
        syn_cnt = float(rng.integers(18, 320))
        ack_cnt = float(rng.integers(0, 12))
        psh_cnt = float(rng.integers(0, 4))
        rst_cnt = float(rng.integers(0, 5))
        init_win = float(rng.choice([256, 512, 1024, 2048], p=[0.35, 0.35, 0.2, 0.1]))
        active_mean = float(rng.uniform(1.0, 25.0))

    elif label == "PortScan":
        dst_port = int(rng.integers(1, 65535))
        flow_dur = float(rng.uniform(15.0, 2500.0))
        fwd_pkts = float(rng.integers(1, 4))
        bwd_pkts = float(rng.choice([0, 1], p=[0.45, 0.55]))
        fwd_max = float(rng.uniform(0, 64))
        fwd_mean = float(fwd_max * rng.uniform(0.6, 1.0))
        bwd_max = float(rng.uniform(0, 64))
        bwd_mean = float(bwd_max * rng.uniform(0.5, 1.0))
        flow_pkts_s = float(rng.uniform(4500, 65000))
        flow_iat_mean = float(rng.uniform(0.001, 0.6))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.05, 0.25))
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.8, 1.2))
        syn_cnt = float(rng.integers(1, 4))
        ack_cnt = float(rng.choice([0, 1], p=[0.6, 0.4]))
        psh_cnt = 0.0
        rst_cnt = float(rng.integers(1, 3))
        init_win = float(rng.choice([1024, 2048, 4096], p=[0.65, 0.25, 0.1]))
        active_mean = float(rng.uniform(0.0, 4.0))

    elif label == "BruteForce":
        dst_port = int(rng.choice([22, 21, 3389, 23], p=[0.55, 0.2, 0.2, 0.05]))
        flow_dur = float(rng.lognormal(mean=11.0, sigma=0.7))
        fwd_pkts = float(rng.integers(14, 48))
        bwd_pkts = float(rng.integers(10, 40))
        fwd_max = float(rng.normal(240, 60))
        fwd_mean = float(fwd_max * rng.uniform(0.45, 0.78))
        bwd_max = float(rng.normal(320, 90))
        bwd_mean = float(bwd_max * rng.uniform(0.4, 0.75))
        flow_pkts_s = float(rng.uniform(400, 5200))
        flow_iat_mean = float(rng.uniform(0.8, 14.0))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.15, 0.45))
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.85, 1.25))
        syn_cnt = float(rng.integers(1, 4))
        ack_cnt = float(rng.integers(10, 45))
        psh_cnt = float(rng.integers(6, 22))
        rst_cnt = float(rng.integers(1, 6))
        init_win = float(rng.choice([14600, 29200, 64240], p=[0.35, 0.45, 0.2]))
        active_mean = float(rng.uniform(10.0, 95.0))

    elif label == "Botnet":
        dst_port = int(rng.choice([6667, 8080, 4444, 443, 9001], p=[0.25, 0.25, 0.2, 0.15, 0.15]))
        flow_dur = float(rng.lognormal(mean=14.6, sigma=0.8))
        fwd_pkts = float(rng.integers(18, 95))
        bwd_pkts = float(rng.integers(14, 80))
        fwd_max = float(rng.normal(185, 45))
        fwd_mean = float(fwd_max * rng.uniform(0.55, 0.85))
        bwd_max = float(rng.normal(420, 120))
        bwd_mean = float(bwd_max * rng.uniform(0.45, 0.75))
        flow_pkts_s = float(rng.uniform(8.0, 95.0))
        flow_iat_mean = float(rng.uniform(350.0, 3200.0))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.02, 0.12))  # Periodic C2 beaconing
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.95, 1.08))
        syn_cnt = float(rng.integers(1, 3))
        ack_cnt = float(rng.integers(15, 90))
        psh_cnt = float(rng.integers(8, 36))
        rst_cnt = float(rng.choice([0, 1], p=[0.8, 0.2]))
        init_win = float(rng.choice([8192, 16384, 65535], p=[0.4, 0.35, 0.25]))
        active_mean = float(rng.uniform(150.0, 900.0))

    else:  # WebAttack (SQLi, XSS, payload anomalies)
        dst_port = int(rng.choice([80, 443, 8080, 8443], p=[0.4, 0.3, 0.2, 0.1]))
        flow_dur = float(rng.lognormal(mean=12.4, sigma=0.75))
        fwd_pkts = float(rng.integers(10, 36))
        bwd_pkts = float(rng.integers(6, 24))
        fwd_max = float(rng.normal(1280, 150))
        fwd_mean = float(fwd_max * rng.uniform(0.55, 0.85))
        bwd_max = float(rng.normal(890, 220))
        bwd_mean = float(bwd_max * rng.uniform(0.35, 0.7))
        flow_pkts_s = float(rng.uniform(120, 1800))
        flow_iat_mean = float(rng.uniform(2.5, 42.0))
        flow_iat_std = float(flow_iat_mean * rng.uniform(0.35, 0.85))
        fwd_iat_mean = float(flow_iat_mean * rng.uniform(0.8, 1.3))
        syn_cnt = float(rng.integers(1, 3))
        ack_cnt = float(rng.integers(8, 32))
        psh_cnt = float(rng.integers(6, 28))
        rst_cnt = float(rng.choice([0, 1, 2], p=[0.7, 0.2, 0.1]))
        init_win = float(rng.choice([29200, 64240, 65535], p=[0.4, 0.4, 0.2]))
        active_mean = float(rng.uniform(35.0, 340.0))

    fwd_max = float(np.clip(fwd_max, 0.0, 1500.0))
    fwd_mean = float(np.clip(fwd_mean, 0.0, fwd_max))
    bwd_max = float(np.clip(bwd_max, 0.0, 1500.0))
    bwd_mean = float(np.clip(bwd_mean, 0.0, bwd_max))
    total_fwd_bytes = float(max(0.0, fwd_pkts * fwd_mean))
    flow_bytes_s = float(np.clip((total_fwd_bytes + bwd_pkts * bwd_mean) / max(flow_dur / 1e6, 1e-4), 0.0, 5000000.0))

    return {
        "Destination Port": float(np.clip(dst_port, 0, 65535)),
        "Flow Duration": float(np.clip(flow_dur, 1.0, 120000000.0)),
        "Total Fwd Packets": float(np.clip(fwd_pkts, 1.0, 5000.0)),
        "Total Backward Packets": float(np.clip(bwd_pkts, 0.0, 5000.0)),
        "Total Length of Fwd Packets": float(np.clip(total_fwd_bytes, 0.0, 1500000.0)),
        "Fwd Packet Length Max": fwd_max,
        "Fwd Packet Length Mean": fwd_mean,
        "Bwd Packet Length Max": bwd_max,
        "Bwd Packet Length Mean": bwd_mean,
        "Flow Bytes/s": flow_bytes_s,
        "Flow Packets/s": float(np.clip(flow_pkts_s, 0.0, 250000.0)),
        "Flow IAT Mean": float(np.clip(flow_iat_mean, 0.0001, 10000.0)),
        "Flow IAT Std": float(np.clip(flow_iat_std, 0.0, 10000.0)),
        "Fwd IAT Mean": float(np.clip(fwd_iat_mean, 0.0001, 10000.0)),
        "SYN Flag Count": float(np.clip(syn_cnt, 0.0, 500.0)),
        "ACK Flag Count": float(np.clip(ack_cnt, 0.0, 5000.0)),
        "PSH Flag Count": float(np.clip(psh_cnt, 0.0, 500.0)),
        "RST Flag Count": float(np.clip(rst_cnt, 0.0, 200.0)),
        "Init_Win_bytes_forward": float(np.clip(init_win, 0.0, 65535.0)),
        "Active Mean": float(np.clip(active_mean, 0.0, 5000.0)),
        # Near-zero variance columns (filtered out by VarianceThreshold < 0.001)
        "Bwd PSH Flags": 0.0,
        "Fwd URG Flags": 0.0,
        "CWE Flag Count": float(rng.choice([0.0, 1.0], p=[0.9995, 0.0005])),
        "ECE Flag Count": 0.0,
        "Label": label,
    }


def generate_zero_day_novel_probe(rng: np.random.Generator) -> Dict[str, float]:
    """
    Generate an out-of-distribution novel attack flow (e.g., encrypted covert tunnel /
    polymorphic C2) that splits Tier-1 supervised probabilities (< 0.75) while
    triggering the Tier-2 Benign-only Isolation Forest Zero-Day Anomaly detector.
    """
    return {
        "Destination Port": float(rng.choice([31337, 51820, 9443, 1883])),
        "Flow Duration": float(rng.uniform(35000000.0, 85000000.0)),
        "Total Fwd Packets": float(rng.integers(28, 65)),
        "Total Backward Packets": float(rng.integers(2, 9)),
        "Total Length of Fwd Packets": float(rng.uniform(24000.0, 58000.0)),
        "Fwd Packet Length Max": float(rng.uniform(760.0, 980.0)),
        "Fwd Packet Length Mean": float(rng.uniform(620.0, 820.0)),
        "Bwd Packet Length Max": float(rng.uniform(1280.0, 1460.0)),
        "Bwd Packet Length Mean": float(rng.uniform(850.0, 1180.0)),
        "Flow Bytes/s": float(rng.uniform(8500.0, 22000.0)),
        "Flow Packets/s": float(rng.uniform(1800.0, 4200.0)),
        "Flow IAT Mean": float(rng.uniform(160.0, 380.0)),
        "Flow IAT Std": float(rng.uniform(1200.0, 3800.0)),
        "Fwd IAT Mean": float(rng.uniform(220.0, 490.0)),
        "SYN Flag Count": float(rng.integers(4, 9)),
        "ACK Flag Count": float(rng.integers(6, 18)),
        "PSH Flag Count": float(rng.integers(45, 95)),
        "RST Flag Count": float(rng.integers(22, 48)),
        "Init_Win_bytes_forward": float(rng.choice([384, 768, 3072])),
        "Active Mean": float(rng.uniform(1400.0, 3200.0)),
    }
