# NEXUS AI Copilot

> **Detect. Investigate. Correlate. Diagnose.**

NEXUS AI Copilot is an AI-assisted, multi-agent incident investigation and root-cause analysis platform. It helps engineering teams turn telemetry, application logs, events, and configuration signals into evidence-backed diagnostic findings.

The platform is designed to explain **what happened, why it may have happened, and which evidence supports the diagnosis**—while keeping investigation read-only.

---

## Table of Contents

- [Overview](#overview)
- [Problem](#problem)
- [Solution](#solution)
- [Key Features](#key-features)
- [Five-Agent Workflow](#five-agent-workflow)
- [Evaluation Center](#evaluation-center)
- [Technology Stack](#technology-stack)
- [Architecture at a Glance](#architecture-at-a-glance)
- [Getting Started](#getting-started)
- [Demo Scenarios](#demo-scenarios)
- [Security and Responsible Use](#security-and-responsible-use)
- [Project Structure](#project-structure)
- [Current Scope and Limitations](#current-scope-and-limitations)
- [Team](#team)

---

## Overview

Modern applications generate large volumes of metrics, logs, and events. When an incident occurs, engineers often need to correlate information across multiple services and infrastructure layers before they can identify the underlying cause.

NEXUS AI Copilot brings these investigation steps into one workflow. It analyzes supplied operational evidence, detects abnormal signals, examines relationships between signals, proposes a root-cause hypothesis, and checks whether the cited evidence supports that hypothesis.

NEXUS is an **investigation and decision-support system**. It does not automatically modify infrastructure, deploy code, restart services, or execute remediation actions.

## Problem

Incident investigation can be slow and fragmented:

- Relevant evidence is spread across metrics, logs, events, and configuration data.
- A symptom in one service may be caused by a dependency in another layer.
- Correlations are difficult to identify manually during an active incident.
- AI-generated explanations can sound convincing even when evidence is missing.
- Teams need a traceable explanation, not just a generic alert.

## Solution

NEXUS AI Copilot provides a structured, multi-agent diagnostic workflow. It processes incident data, identifies abnormal behavior, investigates supporting evidence, correlates related signals, and produces a diagnosis with confidence and verification information.

Its guiding principle is:

**A diagnosis should be supported by observable evidence. If the evidence is insufficient, the system should communicate uncertainty rather than invent an explanation.**

## Key Features

- **Anomaly detection:** identifies unusual behavior in supplied telemetry.
- **Telemetry normalization:** extracts numeric time series from supported nested and timestamped data structures.
- **Log and event investigation:** uses operational messages and events as diagnostic evidence.
- **Signal correlation:** calculates relationships between suitable metric series and reports when a correlation cannot be calculated.
- **Multi-agent diagnosis:** separates observation, investigation, correlation, diagnosis, and verification.
- **Evidence-linked findings:** associates diagnostic claims with available evidence identifiers.
- **Confidence and verification:** communicates diagnostic confidence and checks evidence references.
- **NEXUS Copilot:** provides an AI-assisted interface for exploring investigation findings.
- **Evaluation Center:** supports inspection and execution of the supplied multi-level diagnostic benchmark.
- **Audit trail:** records investigation activity for traceability.
- **Read-only workflow:** recommends investigation or remediation steps without executing changes to the monitored system.

## Five-Agent Workflow

The investigation is organized into five stages:

| Agent | Responsibility |
|---|---|
| **1. Observer Agent** | Examines telemetry and flags abnormal signals. |
| **2. Investigator Agent** | Inspects logs, events, and contextual evidence around the incident. |
| **3. Correlation Agent** | Examines relationships between signals and relevant system layers. |
| **4. Diagnostic Agent** | Develops a root-cause hypothesis from the collected evidence. |
| **5. Verification Agent** | Checks evidence references and evaluates whether the diagnosis is supported. |

### Typical workflow

1. An operator supplies an incident dataset or supported evidence.
2. NEXUS normalizes the input and extracts available telemetry.
3. The Observer identifies abnormal signals.
4. The Investigator examines related logs and events.
5. The Correlation Agent analyzes relationships between signals.
6. The Diagnostic Agent proposes a likely root cause and supporting explanation.
7. The Verification Agent checks evidence references and flags unsupported claims.
8. The dashboard presents the investigation results for human review.

## Evaluation Center

The project includes a multi-level diagnostic evaluation dataset containing **5 levels and 15 diagnostic cases**.

The Evaluation Center is intended to help inspect individual cases, run investigations, and review post-run evaluation results.

The benchmark separates diagnostic input from hidden expected answers. Expected diagnoses and evaluator checks should only be used after an agent run for evaluation—not supplied to the diagnostic agents as input.

> Benchmark scores are evaluation results for the supplied test set. They should not be interpreted as a guarantee of accuracy on unseen production incidents. Independent testing with additional scenarios is recommended.

## Technology Stack

The current project uses the following technologies and components:

- **Backend:** Python, FastAPI, Uvicorn
- **AI integration:** Google Gemini through the official `google-genai` SDK
- **Data and persistence:** SQLite
- **Machine learning / numerical analysis:** scikit-learn and NumPy where installed and available; fallback analysis may be used when optional dependencies are unavailable
- **Frontend:** HTML, CSS, JavaScript
- **Testing:** Python-based validation and diagnostic evaluation tests

The exact runtime behavior depends on installed dependencies and environment configuration.

## Architecture at a Glance

```text
Incident Dataset
      |
      v
Input Validation & Telemetry Normalization
      |
      v
Observer Agent
      |
      v
Investigator Agent
      |
      v
Correlation Agent
      |
      v
Diagnostic Agent
      |
      v
Verification Agent
      |
      v
Evidence-backed Findings
      |
      v
NEXUS Dashboard / NEXUS Copilot
      |
      v
Human Review
```

## Getting Started

### Prerequisites

- Python 3.10 or a version supported by the dependencies in `backend/requirements.txt`
- pip
- A modern web browser
- A Google Gemini API key if you want to use live Gemini-powered diagnosis

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd <YOUR_REPOSITORY_FOLDER>
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install backend dependencies

```bash
pip install -r backend/requirements.txt
```

### 4. Configure environment variables

Create the environment file in the location expected by the backend configuration. Add your Gemini API key using the exact variable name read by the project code.

Do not commit API keys, passwords, tokens, database files containing private data, or other secrets to GitHub. Keep local environment files out of version control.

### 5. Start the backend

From the repository root:

```bash
uvicorn backend.main:app --reload
```

If the backend is configured to run as a module from inside the `backend` directory instead, use:

```bash
cd backend
uvicorn main:app --reload
```

### 6. Open the frontend

Serve the frontend files using a local static web server, then open the local address it prints:

```bash
python -m http.server 5502
```

Run the frontend server from the directory containing `index.html`. If your project uses a different frontend serving configuration or port, follow that configuration.

> **Configuration note:** Verify the repository's actual environment-variable names, frontend API base URL, and launch configuration before publishing. The commands above cover the common local setup; adjust them if the checked-in project configuration differs.

## Demo Scenarios

Use synthetic or sanitized data when demonstrating the platform. These scenarios are examples of the types of incidents NEXUS can investigate:

1. **E-commerce API latency spike** — rising request volume, database connection pressure, increased response latency, and HTTP errors.
2. **Banking authentication anomaly** — an increase in failed login attempts, authentication latency, and account lockout events.
3. **Healthcare database storage pressure** — rising disk utilization, transaction-log growth, write latency, and failed transactions.

These are illustrative scenarios, not real incident reports. Treat the proposed causes as hypotheses until verified against the evidence.

## Security and Responsible Use

- NEXUS is designed as a **read-only diagnostic workflow**.
- It should not execute remediation actions or change production infrastructure.
- Keep API keys and credentials outside source control.
- Use sanitized data for demos and testing; do not upload personal, patient, financial, or other sensitive production records.
- Treat AI-generated diagnoses as hypotheses that require human review.
- A confidence score is not proof. Review the cited evidence and any verification warnings before acting.
- Do not expose hidden benchmark answer keys to the diagnostic agents.

## Project Structure

The repository includes the following major components (names may evolve as development continues):

```text
NEXUS-AI/
├── backend/
│   ├── main.py
│   ├── database.py
│   ├── dataset_engine.py
│   └── requirements.txt
├── samples/
│   └── nexus_ai_multilevel_diagnostic_demo.json
├── tests/
│   ├── core_checks.py
│   └── test_multilevel_eval.py
├── benchmarks/
│   └── MULTILEVEL_EVAL_RESULTS.md
├── index.html
├── styles.css
├── app.js
├── engine.js
├── eval_center.js
└── README.md
```

## Current Scope and Limitations

NEXUS is an evolving prototype. Its results depend on the quality, completeness, and format of the supplied evidence, as well as the availability of configured AI and optional analytical dependencies.

- Missing or incomplete telemetry can limit correlation and diagnosis.
- AI-generated root-cause findings may be uncertain or incorrect.
- Benchmark performance on the included cases does not establish general performance on unseen incidents.
- Optional machine-learning dependencies may not be available in every environment; check runtime logs to confirm which analysis path was used.
- Human review is required before making operational decisions.

## Team

**Team Kanerasi**

Built as an AI-assisted incident investigation and root-cause analysis project for the IIT Madras hackathon.

Add contributor names, roles, and profile links here before publishing.

---

## License

Choose and add a license before presenting this repository as open source. Until a license is included, do not assume others have permission to reuse, modify, or distribute the code.
