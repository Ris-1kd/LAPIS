"""Run independent model reviews of frozen, straight-line data-flow examples."""
import ast
import csv
import hashlib
import json
from pathlib import Path

from .llm import chat_json
from .model_experiment import judge_examples


CHAIN_PROMPT = """Compare the observed sequence against an independently annotated reference.
The first and last nodes are endpoints. Intermediate reference nodes are required checkpoints.
Return match when endpoints agree and all checkpoints occur in order, allowing extra observed
intermediate nodes. Return mismatch for contradictory endpoints or missing/reordered checkpoints
in a complete observation. Return unknown when the reference has no intermediate annotations,
the observation is incomplete, or evidence is insufficient. Return only JSON {"label": ...}.
Node identifiers are opaque and share the same mapping within this comparison."""


def read_chains(raw):
    rows = json.loads(raw)
    if not isinstance(rows, list) or not rows:
        raise ValueError("Expected a nonempty list of frozen chain comparisons")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "reference", "observed", "complete"}:
            raise ValueError("Expected id, reference, observed and complete")
        item = row["id"]
        if not isinstance(item, str) or not item.strip() or item in seen:
            raise ValueError("Expected unique nonempty chain IDs")
        seen.add(item)
        if type(row["complete"]) is not bool:
            raise ValueError("Expected a boolean observation completeness flag")
        for key in ("reference", "observed"):
            nodes = row[key]
            if not isinstance(nodes, list) or not all(isinstance(n, str) and n.strip() for n in nodes):
                raise ValueError("Expected ordered lists of annotated node identifiers")
    return rows


def judge_chain(row, config):
    # Apply one pseudonym map to both sequences. Dataset IDs and locations stay local.
    symbols = {}
    payload = {"complete": row["complete"]}
    for key in ("reference", "observed"):
        payload[key] = [symbols.setdefault(n, len(symbols)) for n in row[key]]
    if len(payload["reference"]) < 3 or not row["complete"] or not payload["observed"]:
        return "unknown"
    reply = chat_json(CHAIN_PROMPT + "\n" + json.dumps(payload), config)
    if not isinstance(reply, dict) or set(reply) != {"label"} or reply["label"] not in ("match", "mismatch", "unknown"):
        raise ValueError("Invalid LLM-B chain verdict")
    return reply["label"]


def review_batch(samples, out, config, chains=None):
    """Review a JSON list of {id, rule, snippet} and export offline-reviews CSV."""
    raw = Path(samples).read_bytes()
    rows = json.loads(raw)
    if not isinstance(rows, list) or (not rows and chains is None):
        raise ValueError("Expected examples or a separate frozen chain batch")
    ids = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "rule", "snippet"}:
            raise ValueError("Expected only id, rule and snippet")
        item = row["id"]
        if not isinstance(item, str) or not item.strip() or item in ids:
            raise ValueError("Expected unique nonempty IDs")
        ids.add(item)
        rule = row["rule"]
        if not isinstance(rule, dict) or set(rule) != {"source", "sink", "entry"} or not all(
                isinstance(x, str) and x.isidentifier() for x in rule.values()):
            raise ValueError("Expected identifier-valued endpoint rule")
        tree = ast.parse(row["snippet"])
        allowed = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Assign,
                   ast.Name, ast.Load, ast.Store, ast.Expr, ast.Call, ast.Constant,
                   ast.Return, ast.Tuple, ast.List, ast.Subscript, ast.Index)
        if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef)
                or any(not isinstance(node, allowed) for node in ast.walk(tree))
                or any(not isinstance(node.func, ast.Name) or node.func.id != rule["sink"]
                       for node in ast.walk(tree) if isinstance(node, ast.Call))):
            raise ValueError("Expected one straight-line function with observation callbacks")
    chain_raw = Path(chains).read_bytes() if chains is not None else None
    chain_rows = read_chains(chain_raw) if chain_raw is not None else []
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    metadata = {"input_sha256": hashlib.sha256(raw).hexdigest(), "model": config.model,
                "sample_count": len(rows)}
    if chain_raw is not None:
        metadata.update(chain_sha256=hashlib.sha256(chain_raw).hexdigest(), chain_count=len(chain_rows))
    (out / "batch.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    with (out / "predictions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["task", "item_id", "label"])
        for row in rows:
            # Keep dataset IDs (which may encode the expected label) out of model input.
            _, decision = judge_examples(row["rule"], {"sample": row["snippet"]}, config)
            writer.writerow(["example", row["id"], decision["sample"]])
            stream.flush()
        for row in chain_rows:
            writer.writerow(["chain", row["id"], judge_chain(row, config)])
            stream.flush()
    return out / "predictions.csv"
