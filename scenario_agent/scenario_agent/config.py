import hashlib
import json
import os
from pathlib import Path
from dataclasses import dataclass
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]

def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    temp.replace(path)

@dataclass
class Config:
    root: Path = ROOT

    def __post_init__(self):
        self.root = Path(self.root).resolve()
        load_dotenv(self.root / '.env', override=False)
        self.catalog = self.root / 'data/catalog.sqlite'
        self.index = self.root / 'data/rag'
        self.runs = self.root / 'outputs/runs'
        self.model = os.getenv('GEMINI_MODEL', 'gemini-3.8-flash')
        self.embedding_model = os.getenv('E5_MODEL', 'intfloat/multilingual-e5-small')
        self.embedding_revision = os.getenv('E5_REVISION') or None
        self.cache = self.root / '.cache/huggingface'
        self.free_confirmed = os.getenv('GEMINI_FREE_TIER_CONFIRMED', '').lower() == 'true'
        timeout = float(os.getenv('GEMINI_TIMEOUT_SECONDS', '300'))
        if not 1 <= timeout <= 600:
            raise ValueError('GEMINI_TIMEOUT_SECONDS must be between 1 and 600')
        self.gemini_timeout_ms = round(timeout * 1000)
        self.gemini_parse_thinking_level = os.getenv('GEMINI_PARSE_THINKING_LEVEL', 'low').strip().lower()
        if self.gemini_parse_thinking_level not in ('low', 'medium', 'high', 'default'):
            raise ValueError('GEMINI_PARSE_THINKING_LEVEL must be low, medium, high or default')
        self.gemini_max_attempts = int(os.getenv('GEMINI_MAX_ATTEMPTS', '1'))
        self.gemini_retry_delay = float(os.getenv('GEMINI_RETRY_DELAY_SECONDS', '5'))
        if not 1 <= self.gemini_max_attempts <= 3:
            raise ValueError('GEMINI_MAX_ATTEMPTS must be between 1 and 3')
        if not 0 <= self.gemini_retry_delay <= 60:
            raise ValueError('GEMINI_RETRY_DELAY_SECONDS must be between 0 and 60')
        self.gemini_progress = os.getenv('GEMINI_PROGRESS', '0').strip().lower() in ('1', 'true', 'yes')
        self.llm_provider = os.getenv('SCENARIO_LLM_PROVIDER', 'gemini').strip().lower()
        self.llm_base_url = os.getenv('SCENARIO_LLM_BASE_URL', 'https://api.deepseek.com')
        self.llm_model = os.getenv('SCENARIO_LLM_MODEL', 'deepseek-chat' if self.llm_provider != 'gemini' else self.model)
        if self.llm_provider != 'gemini':
            self.model = self.llm_model
        self.llm_api_key_file = os.getenv('SCENARIO_LLM_API_KEY_FILE', '')

    def contract_hash(self):
        return digest({p.name: sha256(p) for p in (self.root / 'input/schema').glob('*schema*')})
