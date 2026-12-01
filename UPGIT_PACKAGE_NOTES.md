# Source snapshot - 2026-12-02

Synchronized from the deployed GUI, final_template and Scenario runtime. Includes report UI fixes, behavior tracking, scenario reuse workflows and the current demo source definitions.

This is a source snapshot, not a claim that behavioral detection evaluation is complete. Runtime assessment limitations remain documented in the implementation.

Private application backup is retained separately on the workstation and host; it is not published. It includes configuration and run history. This repository excludes provider keys, live config, raw execution/report history, credentials, environments, generated indexes and private scenario packages.

Source files were checked against the private snapshot SHA-256 manifest. New/changed files were scanned for credential literals and provider/private keys; fixture placeholders were reviewed. No application services were changed for this sync.

Restore application dependencies using the project requirements and example config. Supply private config/secrets separately. A complete VM or Wazuh/Windows backup is not included.
