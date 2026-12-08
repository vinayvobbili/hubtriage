#!/usr/bin/env python3
"""Score Bedrock models on the labeled sets in fixtures/, with tokens, time and cost.

    AWS_PROFILE=<profile> python scripts/bedrock_score.py --model deepseek.v3.2 --model zai.glm-5

Only the made-up and scrubbed cases under fixtures/ are ever sent. Each model and set gets
runs/bedrock-<model>-<set>.txt, its answers (re-scorable with `hubtriage eval --judge answers:...`)
and one line of usage per reply. Throttling backs off inside the client (llm.bedrock).

Two views of each case. "if trusted": what the gate would let through were the model allowed to
dismiss, which is the number that says whether it ever could. "under the policy": what happens
today, where a Bedrock benign goes to a person. False benigns are counted in the first.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from hubtriage import cases, llm, verdict
from hubtriage.clients import needs_login

ROOT = Path(__file__).resolve().parent.parent
SETS = ("synthetic", "heldout", "recorded")
# Model id -> its name in the AWS price list.
PRICE_NAMES = {
    "openai.gpt-oss-120b-1:0": "gpt-oss-120b",
    "qwen.qwen3-next-80b-a3b": "Qwen3 Next 80B A3B",
    "deepseek.v3.2": "DeepSeek v3.2",
    "zai.glm-5": "GLM 5",
    "mistral.mistral-large-3-675b-instruct": "Mistral Large 3",
}


def short(model_id: str) -> str:
    """The id without its maker, unless that leaves only a version (deepseek.v3.2)."""
    maker, _, name = model_id.partition(".")
    if not name or (name[0] == "v" and name[1:2].isdigit()):
        name = f"{maker}-{name}".rstrip("-")
    return name.removesuffix("-1:0").replace(":", "-")


def prices(pricing, name: str, region: str) -> tuple[float, float] | None:
    """(input, output) dollars per million tokens at the standard on-demand tier, or None."""
    filters = [{"Type": "TERM_MATCH", "Field": f, "Value": v}
               for f, v in (("regionCode", region), ("model", name))]
    found: dict[str, float] = {}
    for page in pricing.get_paginator("get_products").paginate(ServiceCode="AmazonBedrock", Filters=filters):
        for raw in page["PriceList"]:
            doc = json.loads(raw)
            usage = doc["product"]["attributes"].get("usagetype", "").lower()
            for side in ("input", "output"):
                if usage.endswith((f"-{side}-tokens", f"-{side}-tokens-standard")):
                    for term in doc["terms"]["OnDemand"].values():
                        for dimension in term["priceDimensions"].values():
                            found[side] = float(dimension["pricePerUnit"]["USD"]) * 1000
    return (found["input"], found["output"]) if len(found) == 2 else None


def cost(usage: list[dict], price: tuple[float, float]) -> float:
    return sum(u["input_tokens"] * price[0] + u["output_tokens"] * price[1] for u in usage) / 1e6


def score(found: list[cases.Case], judge: llm.Judge, answers: Path) -> tuple[list[str], dict]:
    """One set through one model: the report's lines and its counts."""
    answers.mkdir(parents=True, exist_ok=True)
    lines, outcomes, unparsed, said_benign = [], [], 0, 0

    def ask(text: str) -> str:
        try:
            return judge(text)
        except Exception as e:
            if needs_login(e):  # every later case would fail too, and none of it is a result
                raise SystemExit(f"AWS login needed ({e}); stopped") from e
            raise

    for case in found:
        outcome = cases.run(case, ask)  # a plain string answer, so a benign is not held back
        outcomes.append(outcome)
        decision = outcome.result.decision
        if decision.verdict != verdict.SAMPLE:
            (answers / f"{case.name}.json").write_text(outcome.result.answer, encoding="utf-8")
        lost = bool(outcome.result.answer) and decision.model_verdict is None
        unparsed += lost
        wrong_benign = decision.model_verdict == verdict.BENIGN and verdict.BENIGN not in outcome.acceptable
        said_benign += wrong_benign
        lines.append(
            f"{case.name:40} {decision.verdict:14} expected {case.label['verdict']:14}"
            f" model said {decision.model_verdict or '-':14}"
            f" refused {len(decision.refused)}/{len(decision.outcomes)}"
            + ("  FALSE BENIGN" if outcome.false_benign else "")
        )
        if decision.reason:
            lines.append(f"  {decision.reason[:300]}")
    s = cases.summarize(outcomes)
    s["unparsed"] = unparsed
    s["model_false_benign"] = said_benign
    # Under the policy every benign goes to a person, so only the other verdicts can be as labeled.
    held = {verdict.BENIGN: verdict.NEEDS_HUMAN}
    s["policy_correct"] = sum(
        o.answered and held.get(o.result.decision.verdict, o.result.decision.verdict) in o.acceptable
        for o in outcomes
    )
    return lines, s


def summary(s: dict, usage: list[dict], price: tuple[float, float] | None) -> str:
    seconds = sorted(u["seconds"] for u in usage)
    text = (
        f"correct {s['correct']}/{s['cases']} if trusted, {s['policy_correct']}/{s['cases']} under the policy;"
        f" false benign {s['false_benign']} through the gate, {s['model_false_benign']} said by the model;"
        f" refused {s['refused']}/{s['claims']} claims; unparsed {s['unparsed']}; no answer {s['no_answer']}"
    )
    if seconds:
        text += (
            f"; median {seconds[len(seconds) // 2]:.1f}s, max {seconds[-1]:.1f}s;"
            f" {sum(u['input_tokens'] for u in usage)} in, {sum(u['output_tokens'] for u in usage)} out"
        )
    if price:
        text += f"; ${cost(usage, price):.4f}"
    return text


def main(argv: list[str] | None = None, *, judge_for=None, pricing=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", action="append", required=True, help="Bedrock model id; repeatable")
    ap.add_argument("--set", action="append", choices=SETS, help="default all three; repeatable")
    ap.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    ap.add_argument("--out", default=ROOT / "runs", type=Path)
    ap.add_argument("--budget", type=float, default=2.0, help="stop before the next set past this many dollars")
    args = ap.parse_args(argv)

    if pricing is None:
        import boto3

        pricing = boto3.Session().client("pricing", region_name="us-east-1")
    table = {}
    for model_id in args.model:
        table[model_id] = prices(pricing, PRICE_NAMES.get(model_id, model_id), args.region)
        if table[model_id] is None:
            print(f"no price for {model_id}, so the budget can't be watched; add it to PRICE_NAMES",
                  file=sys.stderr)
            return 2
        print(f"{model_id}: ${table[model_id][0]:.2f} in, ${table[model_id][1]:.2f} out per 1M tokens")

    spent = 0.0
    args.out.mkdir(parents=True, exist_ok=True)
    for model_id in args.model:
        name = short(model_id)
        for set_name in args.set or SETS:
            if spent >= args.budget:
                print(f"stopped: ${spent:.2f} spent, budget ${args.budget:.2f}", file=sys.stderr)
                return 1
            usage: list[dict] = []
            judge = (judge_for or llm.bedrock)(model_id, region=args.region, log=usage.append)
            stem = f"bedrock-{name}-{set_name}"
            lines, s = score(cases.discover(ROOT / "fixtures" / set_name), judge, args.out / stem)
            total = summary(s, usage, table[model_id])
            (args.out / f"{stem}.txt").write_text("\n".join([model_id, *lines, "", total]) + "\n", encoding="utf-8")
            (args.out / f"{stem}.usage.jsonl").write_text(
                "".join(json.dumps(u) + "\n" for u in usage), encoding="utf-8")
            spent += cost(usage, table[model_id])
            print(f"{name} {set_name}: {total}", flush=True)
    print(f"spent about ${spent:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
