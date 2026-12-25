# AegisXAI — Dual-XAI Real-Time Network Intrusion Detection, Zero-Day Defense & Autonomous SOC Response System

AegisXAI extends the **xNIDS** explainable intrusion detection methodology (Pavuluri & Babu, 2026) with real-time WebSocket / Serverless packet-flow streaming, **Dual-Layer Explainability (TreeSHAP + LIME)**, **Section 5.4 Quantitative XAI Trust Metrics**, **Tier-2 Unsupervised Zero-Day Anomaly Fallback**, an **Analyst-in-the-Loop Feedback & Incremental Retraining Pipeline**, and an interactive **"What-If" & Adversarial Perturbation Simulator**.

---

## System Architecture

```mermaid
flowchart LR
    Stream["Traffic Replay / CSV Upload / What-If Simulator"] --> Prep["Preprocessing (MinMax [0,1], Var>=0.001, Top-20)"]
    Prep --> Tier1["Tier-1 Supervised (XGBoost / LightGBM / RF)"]
    Prep --> Tier2["Tier-2 Zero-Day Guard (Benign-Only Isolation Forest)"]
    Tier1 --> Gate{"Confidence < 0.75 & Anomaly?"}
    Tier2 --> Gate
    Gate -->|No| Known["Known Class Verdict"]
    Gate -->|Yes| ZeroDay["Zero-Day Anomaly Escalation"]
    Known --> FastXAI["Fast Path (<10ms): TreeSHAP"]
    ZeroDay --> FastXAI
    FastXAI --> WS["FastAPI WebSocket /ws/traffic & REST (or Vercel /api/*)"]
    WS --> UI["Next.js SOC Command Center (Vercel)"]
    UI -->|On-Demand Triage| DeepXAI["Deep Path: LIME Conditional Rules"]
    FastXAI --> Mit["Auto-Mitigation (iptables / Suricata / WAF)"]
    UI -->|TP / FP Labels| DB["SQLite / Serverless Feedback Store"]
    DB -->|One-Click Retrain| Tier1
```

---

## Deploying on Vercel

AegisXAI supports **two deployment topologies** on Vercel without code changes:

### Option 1: Standalone 1-Click Vercel Deployment (No External Backend Required)
The Next.js frontend includes built-in App Router API routes (`/api/health`, `/api/metrics`, `/api/stream/tick`, `/api/stream/control`, `/api/stream/upload`, `/api/explain/lime`, `/api/predict/simulate`, `/api/alerts`, `/api/alerts/[id]/feedback`, `/api/model/retrain`) powered by `src/lib/serverlessEngine.ts` and the pre-trained `src/data/benchmark_report.json`.

1. Push this repository to GitHub/GitLab/Bitbucket.
2. Import the project in the **Vercel Dashboard**.
3. Set **Root Directory** to `frontend`.
4. Leave environment variables empty and click **Deploy**.
   - Or deploy via CLI:
     ```bash
     cd frontend
     npx vercel --prod
     ```

### Option 2: Full-Stack Split (Vercel Frontend + FastAPI Python ML & WebSocket Backend)
For full Python `XGBoost` / `LightGBM` / `Random Forest` / `Isolation Forest` / `TreeSHAP` / `LIME` + `SQLite` + `/ws/traffic` WebSockets:

1. **Deploy `/backend`** using the included `backend/Dockerfile` or `render.yaml` (on Render, Railway, or Fly.io):
   - Set `ALLOWED_ORIGINS=https://your-app.vercel.app` on the backend service.
2. **Deploy `/frontend`** on Vercel (Root Directory: `frontend`) and set Vercel Environment Variables:
   - `NEXT_PUBLIC_API_URL=https://your-aegisxai-backend.onrender.com`
   - `NEXT_PUBLIC_WS_URL=wss://your-aegisxai-backend.onrender.com`

---

## Base Paper (xNIDS) Comparison

| Capability | xNIDS Baseline (Pavuluri & Babu, 2026) | AegisXAI Production Extension |
| --- | --- | --- |
| **Classification Engine** | Offline multi-class XGBoost | Benchmarked **XGBoost**, **LightGBM**, **Random Forest** with inverse class weights |
| **Unknown / Novel Threats** | Closed-set supervised classes only | **Tier-2 Benign-Only Isolation Forest** escalating low-confidence outliers (`< 0.75`) as `Zero-Day Anomaly` |
| **Explainability** | Batch SHAP or LIME comparison | **Dual-Layer XAI**: Sub-10ms **TreeSHAP** on every flow + on-demand **LIME** sparse conditional bounds |
| **XAI Trust Evaluation** | Offline Section 5.4 benchmark | Live exposed **Fidelity**, **Stability (Top-5 Jaccard)**, **Sparsity**, and **Explanation Latency (ms)** |
| **SOC Actionability** | Feature attribution plots | Auto-generated **iptables**, **Suricata/Snort**, **Cloudflare WAF** rules & plain-English analyst narrative |
| **Model Lifecycle** | Static trained model | **SQLite** alert persistence, analyst **TP/FP feedback loop**, and **one-click incremental recalibration** |
| **Interactive Testing** | None | Live **"What-If" & Adversarial Perturbation Simulator** + **WebSocket / Serverless** replay (`1x`/`2x`/`5x` + CSV upload) |

---

## Local Development

### 1. Backend Setup & Model Training
```bash
cd backend
python -m pip install -r requirements.txt
python train_pipeline.py --samples 12000
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`. (To test Vercel standalone serverless mode locally without Python running, set `NEXT_PUBLIC_STANDALONE=true` before `npm run dev`.)
