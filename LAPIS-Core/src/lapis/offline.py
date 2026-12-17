"""Command-line adapters and compatibility imports for offline evaluation."""
import hashlib
import json
from pathlib import Path

from .assessment import analyze_failures, compare_strategies, evaluate_reviews, evaluate_rules
from .assessment.ablation import export_pairs, paired
from .assessment.metrics import RULES, LABELS, load, score
from .assessment.rules import leakage

failures = analyze_failures


def register(subparsers):
    for mode in ("rules", "reviews", "failures", "ablation"):
        parser = subparsers.add_parser("offline-" + mode, help="Offline evaluation: " + mode)
        parser.set_defaults(offline_mode=mode)
        parser.add_argument("--out", required=True, type=Path)
        if mode == "failures":
            parser.add_argument("--suite", required=True, type=Path)
            continue
        parser.add_argument("--reference", required=True, type=Path)
        parser.add_argument("--predictions", required=True, type=Path)
        if mode == "rules":
            parser.add_argument("--prompt", required=True, type=Path)
            parser.add_argument("--forbidden", type=Path)
        if mode == "ablation":
            parser.add_argument("--second", required=True, type=Path)


def run(args):
    mode = args.offline_mode
    paths = {k: v for k, v in vars(args).items() if isinstance(v, Path) and k != "out"}
    out = args.out
    if out.suffix != ".json":
        raise ValueError("--out must end in .json")
    outputs = [out]
    if mode == "ablation":
        outputs.extend([out.with_suffix(".md"), out.with_suffix(".svg")])
    if any(p.resolve() == v.resolve() for p in outputs for v in paths.values()):
        raise ValueError("Output overlaps an input")
    hashes = {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in paths.items()}
    if mode == "failures":
        result = analyze_failures(args.suite)
    elif mode == "rules":
        result = evaluate_rules(args.reference, args.predictions, args.prompt, args.forbidden)
    elif mode == "reviews":
        result = evaluate_reviews(args.reference, args.predictions)
    else:
        result = compare_strategies(args.reference, args.predictions, args.second)
    out.parent.mkdir(parents=True, exist_ok=True)
    if mode == "ablation":
        export_pairs(out, result["comparison"])
    result.update(mode=mode, input_sha256=hashes)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print(out)
