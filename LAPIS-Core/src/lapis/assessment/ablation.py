from pathlib import Path

from .metrics import RULES, LABELS, load, score


def paired(reference, first, second):
    labels = {**RULES, **LABELS}
    result = {}
    for task, choices in labels.items():
        keys = [k for k, v in reference.items() if k[0] == task and v in choices]
        if not keys:
            continue
        pairs = [k for k in keys if first.get(k) in choices and second.get(k) in choices]
        a = sum(first[k] == reference[k] for k in pairs)
        b = sum(second[k] == reference[k] for k in pairs)
        result[task] = dict(eligible=len(keys), paired=len(pairs), excluded=len(keys)-len(pairs),
                            correct_a=a, correct_b=b,
                            gained=sum(first[k] != reference[k] == second[k] for k in pairs),
                            lost=sum(first[k] == reference[k] != second[k] for k in pairs),
                            delta=(b-a)/len(pairs) if pairs else None)
    return result


def export_pairs(out, rows):
    lines = ["| Task | Paired / eligible | A correct | B correct | Gained | Lost | Delta (pp) |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="640" height="{60+len(rows)*72}">',
           '<rect width="100%" height="100%" fill="white"/>',
           '<text x="12" y="26">Paired accuracy (0–100%)</text>']
    for i, (task, r) in enumerate(rows.items()):
        n = r["paired"]
        delta = f'{100*r["delta"]:+.1f}' if n else "N/A"
        lines.append(f'| {task} | {n}/{r["eligible"]} | {r["correct_a"]} | {r["correct_b"]} | '
                     f'{r["gained"]} | {r["lost"]} | {delta} |')
        y = 44 + i*72
        svg.append(f'<text x="12" y="{y+18}">{task} (n={n})</text>')
        for j, color in enumerate(("#235789", "#ad4813")):
            arm = "AB"[j]
            rate = r["correct_" + arm.lower()] / n if n else None
            label = f"{rate:.1%}" if n else "N/A"
            top = y + 26*j
            svg.append(f'<text x="176" y="{top+15}">{arm}</text>'
                       f'<rect x="200" y="{top}" width="{360*(rate or 0)}" height="18" fill="{color}"/>'
                       f'<text x="570" y="{top+15}">{label}</text>')
    out.with_suffix(".md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    out.with_suffix(".svg").write_text("\n".join(svg+["</svg>"]), encoding="utf-8")


def compare_strategies(reference, first, second):
    """Compare two sets of decisions for the same frozen evaluation items."""
    labels = {**RULES, **LABELS}
    truth, a, b = (load(Path(file), labels) for file in (reference, first, second))
    return {"metrics": score(truth, a, labels), "metrics_b": score(truth, b, labels),
            "comparison": paired(truth, a, b)}
