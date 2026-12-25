"""Standalone training script for AegisXAI (synthetic CIC-IDS2017/UNSW-NB15 generator or custom CSV)."""

import argparse
import json
from pathlib import Path
from app.ml.trainer import train_and_save_all


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train AegisXAI Tier-1 classifiers, Tier-2 Isolation Forest, and XAI benchmarks."
    )
    parser.add_argument(
        "--dataset",
        type=str,
        default=None,
        help="Optional path to a CIC-IDS2017 or UNSW-NB15 CSV file. Uses built-in realistic generator if omitted.",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=12000,
        help="Number of synthetic flows to generate when --dataset is not provided (default: 12000).",
    )
    args = parser.parse_args()

    print("[AegisXAI] Starting training & XAI benchmarking pipeline...")
    report = train_and_save_all(dataset_path=args.dataset, n_synthetic=args.samples)
    print(f"[AegisXAI] Artifacts saved to: {Path(__file__).resolve().parent / 'app' / 'models'}")
    print("[AegisXAI] Model Benchmarks:")
    for row in report["model_benchmarks"]:
        print(
            f"  - {row['model']:14s} | Acc={row['accuracy']:.4f} | Macro-F1={row['macro_f1']:.4f} "
            f"| Recall={row['recall']:.4f} | FPR={row['fpr']:.4f} | Latency={row['inference_ms']:.3f} ms"
        )
    print("[AegisXAI] XAI Quality Comparison (SHAP vs LIME):")
    print(json.dumps(report["xai_comparison"], indent=2))


if __name__ == "__main__":
    main()
