# Contributing

Thanks for your interest in SentinelForce AI.

## Before you start

- Read the [Code of Conduct](CODE_OF_CONDUCT.md).
- Open an issue to discuss significant changes before writing code.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Development setup

```bash
git clone https://github.com/Baodeptraii/sentinalforce_ai.git
cd sentinalforce_ai/GUI && python -m venv .venv && source .venv/bin/activate && pip install -e .
cd ../scenario_agent && pip install -e .
```

Use Python 3.11+ and Node.js 20+ (UI tests).

## Workflow

1. Fork the repository and create a branch: `feature/<topic>` or `fix/<topic>`.
2. Keep changes focused; add or update tests next to the code (`GUI/tests`, `scenario_agent/tests`).
3. Run the checks:
   ```bash
   python -m compileall -q GUI scenario_agent final_template
   node GUI/tests/flow-core.test.cjs
   ```
4. Commit with clear imperative messages (`Fix scope check for IPv6 targets`).
5. Open a pull request using the template.

## Rules

- **No secrets or runtime data.** Do not commit `.env`, `config.json`, API keys, credentials, telemetry reports, execution history, model files or indexes.
- **Stay in scope.** New abilities must be bounded, catalog-defined and limited to lab targets.
- **Claims need evidence.** Do not describe detection as proven unless the evidence supports it; keep "not evaluable" states honest.
- Follow the style of the surrounding code.

## Licence

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
