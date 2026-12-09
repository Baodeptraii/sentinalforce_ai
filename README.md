<div align="center">

<img src="logo.jpg" alt="SentinelForce AI" width="120">

# SentinelForce AI

**AI-agent platform for measuring how well a SOC detects real attacker behaviour.**

Survey a target → plan a grounded attack scenario → execute it safely → correlate Wazuh telemetry → score detection coverage.

[![CI](https://github.com/Baodeptraii/sentinalforce_ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Baodeptraii/sentinalforce_ai/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-005571)

</div>

---

## Why this exists

A SOC that raises many alerts is not necessarily a SOC that *detects attacks*. In our lab data, 95% of executed steps produced some alert, yet only 4% matched the specific technique under test. SentinelForce AI automates the purple-team loop that exposes this gap and turns it into a reproducible, evidence-backed score.

![Overall SOC assessment: 45/100, with visibility 95% but behaviour-level detection 15%](docs/images/soc-overview.png)

![Detection by ATT&CK tactic and by evidence level](docs/images/soc-coverage.png)

## How it works

```
 Target ──► Survey Agent ──► Scenario Agent ──► Guarded execution ──► Telemetry ──► Assessment
 (lab)      LangGraph +      RAG over ATT&CK    CALDERA / Sandcat     Wazuh API     Visibility · Detection
            CALDERA tools    + Atomic catalog   scope-checked         correlation   · Coverage · Quality
```

| Stage | What it does |
|---|---|
| **Survey Agent** (`GUI/`) | Evidence-grounded reconnaissance of an endpoint and its web application through CALDERA tools, bounded by allow-listed networks, step and time budgets. |
| **Scenario Agent** (`scenario_agent/`) | Catalog-grounded, planning-only agent. Retrieves candidate tests with RAG, validates every step against JSON schemas, and never invents abilities outside the catalog. |
| **Guarded execution** | Runs approved abilities through CALDERA, with HTTP scope enforcement and DVWA session handling. |
| **Telemetry and correlation** | Pulls Wazuh alerts and events for the exact execution window and host, separating *candidate* alerts from alerts *correlated* to the run. |
| **Assessment dashboard** | Per-technique, per-step evidence with explicit "not evaluable" states instead of optimistic guesses. |
| **Detection rules** (`rules/wazuh/`) | 72 proposed Wazuh behaviour rules (IDs `115000+`) aimed at the gaps the assessment finds. |

### Scoring model

`Score = 25% Visibility (V) + 40% Detection (D) + 20% ATT&CK Coverage (C) + 15% Alert Quality (Q)`, with gating conditions that cap the score when behaviour-level detection is not proven. This is a project-specific model, **not** a NIST or MITRE benchmark.

## Results

Measured on a Windows 10 endpoint running DVWA, monitored by Wazuh:

| Metric | Result |
|---|---|
| Knowledge base | 2,035 tests · 134 scenarios · 2,106 embeddings |
| ATT&CK coverage of the knowledge base | 330 / 706 techniques and sub-techniques |
| Survey Agent task completion | 84.3% |
| Scenario Agent task completion | 65.2% |
| Evaluation set | 50 executions · 199 steps · 31 techniques |
| Overall SOC detection score | **44.6 / 100** |

The central finding is the gap between *activity was recorded* and *the behaviour was identified*. Figures come from a single lab environment and should not be generalised to other deployments.

## Repository layout

| Path | Purpose |
|---|---|
| `GUI/` | Web console, Survey Agent, execution, telemetry reports, SOC assessment dashboard. |
| `scenario_agent/` | Scenario planning agent, catalog, RAG, schemas, scenario definitions, DVWA abilities. |
| `final_template/` | Shared contracts, schemas and validation templates. |
| `rules/wazuh/` | Proposed Wazuh rules and their verification results (not deployed by default). |
| `docs/images/` | Screenshots. |

## Quick start

Requirements: Python 3.11+, a CALDERA server and a Wazuh manager inside an **isolated lab**. An LLM provider key is needed only for AI orchestration.

```bash
git clone https://github.com/Baodeptraii/sentinalforce_ai.git
cd sentinalforce_ai
```

**Console**

```bash
cd GUI
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
cp config.example.json config.json                      # set CALDERA URL and allowed networks
python app.py --port 8765                               # http://127.0.0.1:8765
```

**Scenario Agent**

```bash
cd scenario_agent
python -m venv .venv && source .venv/bin/activate
pip install -e .
python -m scenario_agent doctor                         # verify dependencies and data
python -m unittest discover -s tests -v
```

### Configuration

| Item | Notes |
|---|---|
| `GUI/config.json` | Created from `config.example.json`. Never committed. |
| API keys | Referenced by file path (`key_file`); never stored inline. |
| `.env` | Optional, git-ignored. |

Runtime outputs, execution history, telemetry reports, indexes and credentials are excluded from version control.

## Safety and responsible use

This software executes attack techniques. Use it **only** on systems you own or are explicitly authorised to test.

- Execution is restricted to networks in `allowed_networks` and to bounded, catalog-defined abilities.
- The Scenario Agent only plans; execution is a separate, scope-checked step.
- Keep the lab isolated from production networks.

You are responsible for complying with applicable law and your organisation's rules. See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Known limitations

- Validated in one lab (Windows 10 + DVWA + Wazuh); results are not a general SOC benchmark.
- The 72 Wazuh rules are proposed and have not been validated end-to-end on a live manager.
- Scoring weights and gates are not yet calibrated across multiple environments.
- False-positive and detection-latency metrics need labelled benign runs and are not yet reported.

## Roadmap

- Multi-environment evaluation and weight calibration.
- Benign-baseline runs for false-positive and latency metrics.
- Deploy and validate the proposed Wazuh rules, then re-measure.
- Containerised lab setup.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first.

## Authors

Trương Quốc Bảo and Phạm Thị Lệ Quyên, built as a graduation project on SOC detection-capability assessment with AI agents.

## License

Released under the [MIT License](LICENSE). Third-party data and tools (MITRE ATT&CK, Atomic Red Team, CALDERA, Wazuh, DVWA) remain under their own licences.
