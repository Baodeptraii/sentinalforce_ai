"""Allowlisted, bounded source excerpts for explaining the deployed implementation."""
import ast
import hashlib
from pathlib import Path

SOURCES = {
    'target': ('engine/survey.py', 'normalize_request'),
    'survey': ('engine/survey.py', 'execute'),
    'profile': ('engine/survey_output_v2.py', 'convert'),
    'request': ('engine/scenario_bridge.py', 'adapt'),
    'dataset': ('engine/scenario_bridge.py', 'run_worker'),
    'planner': ('engine/scenario_bridge.py', 'start'),
    'validate': ('engine/execution_contracts.py', 'validation'),
    'yaml': ('engine/scenario_actions.py', 'inspect_plan'),
    'approval': ('engine/scenario_execution.py', 'confirm'),
    'caldera': ('engine/scenario_execution.py', 'preview'),
    'telemetry': ('engine/wazuh_connector.py', 'collect'),
    'report': ('engine/report_insights.py', 'build'),
}


def excerpt(node, root=None):
    if node not in SOURCES:
        raise ValueError('Unknown node')
    root = root or Path(__file__).resolve().parents[1]
    relative, name = SOURCES[node]
    path = root / relative
    if path.is_symlink() or root.resolve() not in path.resolve().parents:
        raise ValueError('Invalid source')
    content = path.read_text(encoding='utf-8')
    function = next((n for n in ast.walk(ast.parse(content)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name), None)
    if function is None:
        raise ValueError('Source function unavailable')
    end = min(function.end_lineno, function.lineno + 79)
    from .llm import redact
    code = redact('\n'.join(content.splitlines()[function.lineno - 1:end]))
    return {'path': relative, 'function': name, 'start_line': function.lineno, 'end_line': end,
            'sha256': hashlib.sha256(content.encode()).hexdigest(), 'code': code,
            'truncated': end < function.end_lineno,
            'note': 'Mã hiện đang triển khai; không phải bản mã tại thời điểm chạy lịch sử. Node Scenario/RAG dẫn tới cầu nối gọi runtime riêng.'}
