import re
from pathlib import Path

from .metrics import RULES, load, score


def leakage(prompt, forbidden=None):
    content = prompt.read_text(encoding="utf-8").casefold()
    patterns = {
        "cve_id": r"cve[-_ ]\d{4}[-_]\d{4,}",
        "answer_file": r"manifest\.json|oracle\.json|final-sink-only\.json|\bpo[cC]\b",
        "answer_key": r"expected_(source|sink)|ground_truth|correct_path",
    }
    hits = {k: len(re.findall(v, content)) for k, v in patterns.items()}
    if forbidden:
        terms = {s.strip().casefold() for s in forbidden.read_text(encoding="utf-8").splitlines() if s.strip()}
        hits["distinct_forbidden_terms"] = sum(t in content for t in terms)
    return hits


def evaluate_rules(reference, predictions, prompt, forbidden=None):
    """Score endpoint labels and count indicators of reference data in model input."""
    return {
        "metrics": score(load(Path(reference), RULES), load(Path(predictions), RULES), RULES),
        "leakage_signals": leakage(Path(prompt), Path(forbidden) if forbidden else None),
    }
