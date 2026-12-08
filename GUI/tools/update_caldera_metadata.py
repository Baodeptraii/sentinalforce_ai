# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml>=6,<7"]
# ///
"""Refresh the GUI's read-only CALDERA inventory from adversary files."""

import argparse
import json
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml


def inventory(root: Path) -> dict:
    sources = [("local", root / "data" / "adversaries")]
    sources.extend((path.parent.parent.name, path) for path in sorted(root.glob("plugins/*/data/adversaries")))
    profiles = {}
    for source, directory in sources:
        for path in sorted(directory.rglob("*")):
            if path.suffix.lower() not in {".yaml", ".yml"} or path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > 1_048_576:
                raise ValueError(f"Oversized inventory input: {path.name}")
            document = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            for row in document if isinstance(document, list) else [document]:
                if not isinstance(row, dict):
                    continue
                identifier = row.get("adversary_id") or row.get("id")
                name = row.get("name")
                if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", identifier):
                    continue
                if not isinstance(name, str) or not name.strip():
                    continue
                profile = profiles.setdefault(identifier, {
                    "id": identifier, "name": " ".join(name.split())[:180], "sources": [],
                })
                if source not in profile["sources"]:
                    profile["sources"].append(source)
    if not profiles:
        raise ValueError("No metadata found. Kept the existing snapshot.")
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "items": sorted(profiles.values(), key=lambda profile: (profile["name"].casefold(), profile["id"])),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caldera_root", type=Path)
    parser.add_argument("gui_catalog", type=Path)
    args = parser.parse_args()
    catalog = args.gui_catalog
    data = json.loads(catalog.read_text(encoding="utf-8"))
    if data.get("mode") != "ui_preview" or not isinstance(data.get("items"), list):
        raise SystemExit("Expected the GUI scenario-data.json file.")
    snapshot = inventory(args.caldera_root.resolve())
    data["caldera_inventory"] = snapshot
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=catalog.parent, delete=False) as handle:
        staged = Path(handle.name)
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    try:
        staged.chmod(stat.S_IMODE(catalog.stat().st_mode))
        staged.replace(catalog)
    finally:
        staged.unlink(missing_ok=True)
    print(f"{len(snapshot['items'])} CALDERA profile metadata entries")


if __name__ == "__main__":
    main()
