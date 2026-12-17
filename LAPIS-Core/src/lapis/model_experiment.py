"""Two-stage model experiment on generated Python data-flow examples."""
import ast
import json
from pathlib import Path

from .llm import chat_json, config_from_env
from .rule_knowledge import bundle

PROGRAM = """def render(value, sink):
    sink(value)
"""
GENERATOR = """Identify the public entry function, input data parameter, and output
callback in this Python snippet. Return only JSON with string properties entry,
source and sink. Use identifiers from the snippet. The sink identifies the
callback that receives data. No external project information is available."""
REVIEWER = """Review each snippet independently under the supplied endpoint rule.
Label positive if the source value can reach the sink argument through an
explicit data dependence, negative if it cannot, or unknown if evidence is
insufficient. Return JSON mapping each example ID to its label. Do not assume
any particular number of positive or negative examples."""


def generate_rule(program, config):
    return _generate_rule(program, config, bundle())


def _generate_rule(program, config, knowledge):
    prompt = GENERATOR + "\n" + json.dumps({"background": knowledge, "snippet": program}, ensure_ascii=False)
    rule = chat_json(prompt, config)
    function = ast.parse(program).body[0]
    parameters = {arg.arg for arg in function.args.args}
    if (set(rule) != {"entry", "source", "sink"}
            or not all(isinstance(value, str) for value in rule.values())
            or rule["entry"] != function.name
            or rule["source"] not in parameters or rule["sink"] not in parameters
            or rule["source"] == rule["sink"]):
        raise ValueError("Generated rule does not identify distinct parameters of the entry function")
    return prompt, rule


def judge_examples(rule, examples, config):
    prompt = REVIEWER + "\n" + json.dumps({"rule": rule, "examples": examples})
    labels = chat_json(prompt, config)
    if set(labels) != set(examples) or any(
            label not in ("positive", "negative", "unknown") for label in labels.values()):
        raise ValueError("Reviewer must supply one valid label for every example")
    return prompt, labels


def run(out, generator_config, reviewer_config):
    """Write each completed stage so a reviewer failure preserves the generated rule."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    knowledge = bundle()
    prompt, rule = _generate_rule(PROGRAM, generator_config, knowledge)
    def save(name, data):
        (out / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    save("generated_rule.json", dict(prompt=prompt, model=generator_config.model, knowledge_version=knowledge["version"],
                                     knowledge_sha256=knowledge["sha256"], rule=rule))
    examples = {"a": PROGRAM.replace("sink(value)", "alias = value\n    sink(alias)"),
                "b": PROGRAM.replace("sink(value)", 'alias = "fixed"\n    sink(alias)')}
    prompt, labels = judge_examples(rule, examples, reviewer_config)
    save("review.json", dict(prompt=prompt, model=reviewer_config.model, labels=labels))
    reference = {"a": "positive", "b": "negative"}
    result = dict(rule_correct=rule == dict(entry="render", source="value", sink="sink"),
                  correct=sum(labels[k] == v for k, v in reference.items()),
                  total=len(reference), reference=reference)
    save("result.json", result)
    return result


def register(subparsers):
    batch = subparsers.add_parser("review-frozen-examples", help="Judge frozen local data-flow examples with LLM-B")
    batch.add_argument("--chains", type=Path, help="Frozen reference and observed checkpoint sequences")
    batch.add_argument("--samples", required=True, type=Path)
    batch.add_argument("--out", required=True, type=Path)
    batch.add_argument("--reviewer-model")
    parser = subparsers.add_parser("run-model-experiment", help="Run the generated Python flow experiment")
    parser.add_argument("--out", required=True, type=Path, help="New experiment directory")
    parser.add_argument("--generator-model")
    parser.add_argument("--reviewer-model")


def run_command(args):
    if args.command == "review-frozen-examples":
        from .frozen_review import review_batch
        print(review_batch(args.samples, args.out, config_from_env(model=args.reviewer_model), chains=args.chains))
        return
    result = run(args.out, config_from_env(model=args.generator_model),
                 config_from_env(model=args.reviewer_model))
    print(json.dumps(result))
