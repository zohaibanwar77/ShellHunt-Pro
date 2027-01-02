#!/usr/bin/env python3
"""Independent benchmark runner (v6.3.0 prep).

Runs ShellHunt's scanner over an EXTERNAL corpus supplied by a reviewer
(never bundled, never executed) and writes honest results JSON. This is
the protocol for third-party evaluation: the maintainer does not choose
the samples, so the numbers mean more than the synthetic benchmark.

Corpus layout (reviewer-supplied):
    corpus/malicious/   files that SHOULD be flagged (score >= 30)
    corpus/clean/       files that should NOT be flagged (score < 30)

Usage: python scripts/independent_benchmark.py corpus/ [out.json]
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def run(corpus: Path) -> dict:
    from shellhunt.scanner import analyze_content, calculate_score
    result = {"corpus": str(corpus), "threshold": 30}
    for label, folder in (("malicious", corpus / "malicious"),
                          ("clean", corpus / "clean")):
        rows = []
        if folder.is_dir():
            for path in sorted(p for p in folder.rglob("*") if p.is_file()):
                text = path.read_text(encoding="utf-8", errors="replace")
                score = calculate_score(
                    analyze_content(text, filename=path.name))
                rows.append({"file": str(path.relative_to(corpus)),
                             "score": score})
        result[label] = rows
    tp = sum(1 for r in result["malicious"] if r["score"] >= 30)
    fn = len(result["malicious"]) - tp
    fp = sum(1 for r in result["clean"] if r["score"] >= 30)
    tn = len(result["clean"]) - fp
    result["metrics"] = {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
    }
    result["note"] = ("External corpus supplied by the reviewer; samples "
                      "were scanned statically and never executed. "
                      "Publish the corpus source with these numbers.")
    return result


def main(argv) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    data = run(Path(argv[1]))
    out = Path(argv[2]) if len(argv) > 2 else Path(
        "independent-benchmark-results.json")
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(data["metrics"], indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
