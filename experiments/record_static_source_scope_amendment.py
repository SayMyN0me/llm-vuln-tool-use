"""Preserve an audit-driven scope correction without changing frozen inputs."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json

base = Path(__file__).resolve().parent/'results/static_utility_main_2026_11_07'
path = base/'source_scope_amendment.json'
if path.exists():
    raise RuntimeError('Scope amendment already recorded')
value = {
    'recorded_utc': datetime.now(timezone.utc).isoformat(),
    'original_protocol_sha256': hashlib.sha256((base/'protocol.json').read_bytes()).hexdigest(),
    'finding': 'A source audit of ten preselected PrimeVul pairs found that some official func extracts omit standalone preceding return-type/modifier lines. Complete preservation of an official extract is not equivalent to a complete compilable upstream function declaration or project.',
    'correct_scope': '600 full official function-level extracts, unshortened by this project, from 300 vulnerability/fix pairs. Some declarations and project dependencies are absent. Reported original_lines are lines of the official extract.',
    'frozen_prompt_caveat': 'The main frozen prompt described the target function as supplied in full. Preserve that original prompt for reproducibility and disclose this description was too strong; do not interpret model/tool results as full-project analysis.',
    'unchanged': ['all 1100 main inputs and their hashes', 'all benchmark labels', 'main sampling and eligibility',
                  'main A/B/C/D prompts and decoding', 'pre-call feature definition', 'registered primary controllers and group splits'],
    'diagnostic_control': 'Retain all ten audit pairs. Recover missing declaration prefixes only from verified upstream parent/fix files, without guessing headers or stubs. Compare as-provided versus declaration-restored variants under identical secondary tool/model conditions. Keep these controls out of main accuracy and controller training.',
    'interpretation': 'This is an audit-driven descriptive correction and secondary sensitivity test, not a reason to remove hard main examples or relabel them. No root LLM efficacy or utility-class analysis has been inspected at amendment time.'
}
path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')
print(path)
