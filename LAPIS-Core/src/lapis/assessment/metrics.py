import csv
from collections import Counter


LABELS = {"example": ("positive", "negative"), "chain": ("match", "mismatch")}


RULES = {task: ("positive", "negative") for task in ("source", "sink", "entrypoint")}


def load(path, labels=LABELS):
    records = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != ["task", "item_id", "label"]:
            raise ValueError(f"{path}: expected task,item_id,label")
        for row in reader:
            task, item, label = row["task"], row["item_id"], row["label"]
            key = (task, item)
            if (None in row or not item or not item.strip() or task not in labels
                    or label not in (*labels[task], "unknown") or key in records):
                raise ValueError(f"{path}:{reader.line_num}: invalid or duplicate row")
            records[key] = label
    return records


def score(reference, predictions, labels=LABELS):
    if not reference or predictions.keys() - reference.keys():
        raise ValueError("Empty reference or predictions outside the reference set")
    report = {}
    for task, (yes, no) in labels.items():
        counts = Counter((truth, predictions.get(key, "missing"))
                         for key, truth in reference.items() if key[0] == task)
        eligible = sum(n for (truth, _), n in counts.items() if truth != "unknown")
        decided = sum(counts[a, b] for a in (yes, no) for b in (yes, no))
        correct = counts[yes, yes] + counts[no, no]
        tp, tn = counts[yes, yes], counts[no, no]
        fp, fn = counts[no, yes], counts[yes, no]
        positives = sum(n for (truth, _), n in counts.items() if truth == yes)
        report[task] = {
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall_all_positives": tp / positives if positives else None,
            "false_accept_rate_decided": fp / (tn + fp) if tn + fp else None,
            "false_reject_rate_decided": fn / (tp + fn) if tp + fn else None,
            "total": sum(counts.values()), "eligible": eligible, "decided": decided,
            "coverage": decided / eligible if eligible else None,
            "accuracy_on_decided": correct / decided if decided else None,
            "false_accept": counts[no, yes], "false_reject": counts[yes, no],
            "reference_by_prediction": {
                a: {b: counts[a, b] for b in (yes, no, "unknown", "missing")}
                for a in (yes, no, "unknown")
            },
        }
    return report
