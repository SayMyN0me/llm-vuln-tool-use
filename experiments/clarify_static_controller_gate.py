"""Record the code-family interpretation of an ambiguous training gate."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json

base = Path(__file__).resolve().parent/'results/static_utility_main_2026_11_07'
registration = base/'controller_preregistration.json'
output = base/'controller_gate_clarification.json'
if output.exists():
    raise RuntimeError('Clarification already recorded')
value = {
    'recorded_utc': datetime.now(timezone.utc).isoformat(),
    'original_registration_sha256': hashlib.sha256(registration.read_bytes()).hexdigest(),
    'reason': 'The phrase >=5 outer grouping units is ambiguous: each leave-one-CWE-out training fold has only four CWEs. Gates concern diversity of code families, not five held-out mechanisms.',
    'clarification': {'juliet_gate_groups': 'row.group_id, the original code family (40 training families per outer fold)',
                      'primevul_gate_groups': 'row.group_id, the canonical leakage-connected repository/CVE/commit evaluation_group'},
    'unchanged': ['minimum 20 help and 20 harm', 'minimum five code groups for each required class',
                  'Juliet outer and inner CWE isolation', 'PrimeVul outer and inner evaluation-group isolation',
                  'training-only preprocessing and threshold tuning', 'full test scoring and gate fallback'],
    'timing': 'Clarified during model collection, before the root or controller agent inspected any LLM efficacy or utility-class counts. Dataset selection and model prompts are unchanged.'
}
output.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')
print(output)
