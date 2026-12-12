"""Step 7: score the whole pipeline against the planted root causes.

For every sample incident it runs condense() and the AI, then checks whether
the AI's top hypothesis names the planted cause (the word groups in
samples/expected.json). It prints the numbers for the resume line.

Run:  .venv/bin/python eval.py            (uses LLM_PROVIDER from .env)
      .venv/bin/python eval.py --no-ai    (token savings only, no AI calls)
"""
import json
import sys
import time
from pathlib import Path

from app.condense import condense
from app.llm import analyze

SAMPLES = Path(__file__).resolve().parent / "samples"


def matches(text, groups):
    text = text.lower()
    return all(any(word in text for word in group) for group in groups)


def main():
    use_ai = "--no-ai" not in sys.argv
    expected = json.loads((SAMPLES / "expected.json").read_text())["incidents"]
    raw_total = sent_total = found = 0
    rows = []
    for case in expected:
        summary = condense((SAMPLES / case["file"]).read_text(encoding="utf-8", errors="replace"))
        stats = summary["stats"]
        raw_total += stats["raw_tokens_est"]
        sent_total += stats["summary_tokens_est"]
        verdict, top = "-", ""
        if use_ai:
            started = time.time()
            result = analyze(summary)
            seconds = time.time() - started
            if result["ok"]:
                top = result["analysis"]["hypotheses"][0]["cause"]
                ok = matches(top, case["match_groups"])
                found += ok
                verdict = "FOUND" if ok else "MISSED"
            else:
                verdict, top = "AI FAILED", result["detail"]
            top = f"{top}  ({seconds:.0f}s)"
            time.sleep(3)      # stay under free-tier rate limits
        rows.append((case["file"], stats["reduction_pct"], verdict, top))

    for name, pct, verdict, top in rows:
        print(f"{name:34} {pct:5.1f}% smaller  {verdict:9} {top}")
    reduction = 100 * (1 - sent_total / raw_total)
    print(f"\nInput tokens cut by {reduction:.1f}% (~{raw_total:,} -> ~{sent_total:,}, estimated as characters / 4)")
    if use_ai:
        print(f"Root cause correctly identified in {found} of {len(expected)} test incidents")


if __name__ == "__main__":
    main()
