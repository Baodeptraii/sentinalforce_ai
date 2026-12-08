# SOC Assessment Platform

Source snapshot of the deployed SOC lab platform: Survey, Scenario planning, guarded execution, telemetry reports, and SOC assessment dashboards.

**Current snapshot: 2026-12-08.** See [deployment status and verification](docs/SYSTEM_SYNC_20261208.md). Older handoffs describe their own dates and may not describe the current deployment.

## Components

- `GUI/`: survey console, telemetry inspection, scenario handoff, and guarded CALDERA integration.
- `scenario_agent/`: catalog-grounded scenario planning and schema validation.
- `final_template/`: shared contracts and templates.
- `scenario_agent/scenarios/`: scenario inputs.
- `scenario_agent/abilities_dvwa/`: bounded DVWA ability definitions.
- [`rules/wazuh/`](rules/wazuh/README.md): proposed Wazuh behaviour rules, verification results, and lab retest guidance. Not installed or validated end-to-end on the manager.

## Screenshots

Representative UI previews from local review:

![Survey workspace](docs/images/survey-workspace.png)
![Scenario workspace](docs/images/scenario-workspace.png)

These images show static UI layout only. They are not evidence of live endpoint execution or SOC detection.

## Safety boundary

This package contains source, schemas, examples, and scenario data only. Runtime outputs, credentials, virtual environments, indexes, model files, and lab-specific secret configuration are intentionally excluded. Review scope and authorization before any lab execution.

## Setup

GUI:

```bash
cd GUI
python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # Linux
pip install -e .
copy config.example.json config.json  # Windows
# cp config.example.json config.json  # Linux
python app.py
```

Scenario Agent:

```bash
cd scenario_agent
python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # Linux
pip install -e .
python -m scenario_agent doctor
python -m unittest discover -s tests -v
```

Build catalog/RAG derived data only from included source data. Never commit `.env`, `config.json`, API keys, host credentials, runtime outputs, or indexes.
