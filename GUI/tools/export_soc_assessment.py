"""Export a pinned offline assessment; never overwrite historical artifacts."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine.soc_assessment import snapshot, render_docx, render_html


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    protected = ('outputs', 'scenario_outputs', 'executions', 'telemetry_reports',
                 'scenario_library', 'scenario_packages', 'audit')
    if (any(p.is_symlink() for p in (output, *output.parents))
            or any(output.resolve().is_relative_to((args.root / p).resolve()) for p in protected)):
        parser.error('Choose a new output directory outside historical storage')
    data = snapshot(args.root, args.manifest)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'assessment.json').write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    (output / 'assessment.docx').write_bytes(render_docx(data))
    page = render_html(data).decode('utf-8').replace('href="/assessment.css"', 'href="assessment.css"')
    page = page.replace(f'href="/api/soc-assessment/{data["snapshot_id"]}/report.docx"', 'href="assessment.docx"')
    page = page.replace(f'href="/api/soc-assessment/{data["snapshot_id"]}"', 'href="assessment.json"')
    page = page.replace('<a href="/report.html">Báo cáo từng phiên</a> · ', '')
    (output / 'assessment.html').write_text(page, encoding='utf-8')
    (output / 'assessment.css').write_bytes((Path(__file__).resolve().parents[1] / 'static/assessment.css').read_bytes())
    print(json.dumps({'snapshot_id': data['snapshot_id'], 'listed': data['listed'], 'attempted': data['attempted'],
                      'distribution': data['distribution']}))


if __name__ == '__main__':
    main()
