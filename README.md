# Sentinel --- Intelligent Endpoint Detection & Incident Response Platform

Sentinel is a modular Endpoint Detection and Response (EDR) platform
designed to monitor endpoint activity, detect suspicious behavior,
analyze potential threats, and support security incident investigation
and response.

It combines endpoint telemetry, behavioral analysis, entropy-based
detection, rule-based scoring, machine learning classification, and
LLM-assisted analysis into a unified detection pipeline.

## Architecture Overview

![Sentinel Architecture](docs/architecture.png)

Sentinel consists of six major subsystems:

1.  **Lab Evaluation** -- Simulates attack scenarios and evaluates
    detection effectiveness.
2.  **Endpoint Detection** -- Collects telemetry, analyzes behavior, and
    identifies suspicious activity.
3.  **SOC Dashboard** -- Provides a centralized interface for security
    analysts.
4.  **Server and Response** -- Coordinates incidents, events, and
    response actions.
5.  **Sandbox and Export** -- Supports isolated analysis and security
    artifact generation.
6.  **AI Integration** -- Uses Ollama and Llama 3.2 for LLM-assisted
    analysis.

## Features

-   Endpoint monitoring and telemetry collection.
-   Honey canary-based detection.
-   Process attribution and monitoring.
-   Entropy-based behavioral analysis.
-   LLM-assisted threat analysis.
-   Rule-based detection and scoring.
-   Machine learning classification.
-   Process allowlisting.
-   Detection-window management.
-   Centralized SOC dashboard.
-   Incident database and live event bus.
-   Response controls through Kill Switch.
-   VirtualBox-based sandbox integration.
-   Evidence packaging.
-   YARA rule generation.
-   STIX threat intelligence export.
-   Automated security report generation.

## Project Structure

``` text
sentinel/
│
├── lab_evaluation/
│   ├── evaluate.py
│   └── simulator.py
│
├── endpoint_detection/
│   ├── agent.py
│   ├── pipeline.py
│   ├── honey.py
│   ├── procinfo.py
│   ├── llm_agent.py
│   ├── entropy.py
│   ├── rules.py
│   ├── classifier.py
│   ├── allowlist.py
│   └── detection_window.py
│
├── shared/
│   └── models.py
│
├── dashboard/
│   ├── App.jsx
│   ├── views.jsx
│   ├── store.js
│   ├── components.jsx
│   └── api.js
│
├── server/
│   ├── app.py
│   ├── db.py
│   ├── bus.py
│   └── killswitch.py
│
├── sandbox/
│   ├── backend.py
│   └── evidence.py
│
├── export/
│   ├── yara_gen.py
│   ├── stix_export.py
│   └── report_gen.py
│
└── docs/
    └── architecture.png
```

> **Note:** This structure is inferred from the architecture diagram and
> should be adjusted to match the actual repository.

## System Components

### 1. Lab Evaluation

Responsible for evaluating Sentinel's detection capabilities.

  File             Description
  ---------------- ----------------------------------------------------
  `evaluate.py`    Evaluation harness for detection performance.
  `simulator.py`   Simulates attack scenarios for controlled testing.

### 2. Endpoint Detection

The primary threat identification subsystem.

  File                    Description
  ----------------------- ----------------------------------------------------
  `agent.py`              Endpoint monitoring agent.
  `pipeline.py`           Coordinates the monitoring and detection pipeline.
  `honey.py`              Honey canary monitoring.
  `procinfo.py`           Process attribution and information collection.
  `llm_agent.py`          LLM-assisted analytical briefs.
  `entropy.py`            Entropy-based analysis.
  `rules.py`              Rule-based detection and scoring.
  `classifier.py`         Machine learning classification.
  `allowlist.py`          Process allowlist verification.
  `detection_window.py`   Detection-window management.

### 3. Shared Contracts

`models.py` contains shared data models and contracts used for
communication between Sentinel components.

### 4. SOC Dashboard

Provides a centralized interface for SOC analysts.

  File               Description
  ------------------ -----------------------------
  `App.jsx`          Main dashboard application.
  `views.jsx`        Dashboard views.
  `store.js`         Dashboard state management.
  `components.jsx`   Reusable UI components.
  `api.js`           Backend API client.

### 5. Server and Response

The backend coordinates incident management, event communication, and
response operations.

  File              Description
  ----------------- -------------------------------
  `app.py`          Main Sentinel API.
  `db.py`           Incident database operations.
  `bus.py`          Live event publishing.
  `killswitch.py`   Response control operations.

### 6. Sandbox and Export

Provides isolated analysis and security artifact generation.

  File               Description
  ------------------ ----------------------------------
  `backend.py`       Sandbox backend.
  `evidence.py`      Evidence packaging.
  `yara_gen.py`      YARA rule generation.
  `stix_export.py`   STIX threat intelligence export.
  `report_gen.py`    Security report generation.

The sandbox subsystem integrates with a VirtualBox Kali Linux virtual
machine.

### 7. AI Integration

Sentinel integrates with **Ollama** and **Llama 3.2** to provide local
LLM-assisted analysis.

The LLM Brief Agent communicates with the local model to generate
analytical context that supplements the detection pipeline.

## Detection Workflow

The detection pipeline follows this general workflow:

``` yaml
Endpoint Activity
       |
       v
 Endpoint Agent
       |
       v
Monitoring Pipeline
       |
       +----> Honey Canary Detection
       |
       +----> Process Attribution
       |
       +----> Entropy Analysis
       |
       +----> LLM-Assisted Analysis
       |
       v
   Rule Scoring
       |
       v
ML Classification
       |
       v
Process Allowlist
       |
       v
 Detection Window
       |
       v
   Sentinel API
       |
       +----> Incident Database
       |
       +----> Live Event Bus
       |
       +----> Kill Switch
       |
       v
  SOC Dashboard
       |
       v
  SOC Analyst
```

## Incident Investigation and Export

Sentinel also provides additional investigation capabilities:

1.  Sandbox execution using the sandbox backend.
2.  Evidence collection and packaging.
3.  YARA detection artifact generation.
4.  STIX threat intelligence export.
5.  Security report generation.

## Technology Stack

  Technology    Purpose
  ------------- ------------------------------------------------------
  Python        Backend, endpoint detection, evaluation, and export.
  React / JSX   SOC dashboard interface.
  JavaScript    Dashboard state and API integration.
  Ollama        Local LLM serving.
  Llama 3.2     AI-assisted security analysis.
  VirtualBox    Virtual machine infrastructure.
  Kali Linux    Sandbox environment.
  YARA          Detection rule generation.
  STIX          Threat intelligence representation.

## Security Considerations

-   Run sandbox workloads in isolated environments.
-   Restrict access to response operations.
-   Protect incident records and collected evidence.
-   Validate telemetry received by the backend.
-   Implement authentication and authorization for APIs.
-   Audit security-sensitive operations.
-   Secure communication between endpoint agents and the server.
-   Treat LLM-generated analysis as supporting information rather than
    authoritative detection evidence.
-   Preserve evidence integrity during packaging and export.

## Evaluation

The Lab Evaluation subsystem supports controlled testing of Sentinel's
detection capabilities.

Suggested evaluation metrics include:

-   Detection accuracy.
-   False-positive rate.
-   False-negative rate.
-   Detection latency.
-   Process attribution accuracy.
-   ML classification performance.
-   System resource consumption.

All testing should be performed in an authorized, isolated lab
environment.

## Future Improvements

-   Enhanced endpoint telemetry collection.
-   Improved behavioral correlation.
-   Advanced incident prioritization.
-   Detection rule tuning and versioning.
-   Enhanced SOC dashboard visualizations.
-   Automated evidence collection.
-   Improved sandbox analysis.
-   Threat intelligence enrichment.
-   Detection performance benchmarking.

## Project Status

Sentinel's architecture defines the major subsystems and their
interactions. Implementation completeness, deployment configuration,
supported operating systems, and production readiness should be verified
against the source code.

## License

Add the applicable project license here.

------------------------------------------------------------------------

**Sentinel --- Monitor. Detect. Analyze. Respond.**
