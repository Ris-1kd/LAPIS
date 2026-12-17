from pathlib import Path

from .metrics import load, score


def evaluate_reviews(reference, predictions):
    """Score a frozen set of reviewer decisions against independent labels."""
    return {"metrics": score(load(Path(reference)), load(Path(predictions)))}
