# Independent benchmark protocol (v6.3.0)

The public benchmark page uses a synthetic, author-written corpus — it
measures pattern/taint detection, not real-world malware coverage. This
protocol lets any reviewer run ShellHunt-Pro on **their own** corpus so
the numbers are independent.

## Protocol

1. Reviewer assembles a corpus (never executed, static scan only):
   `corpus/malicious/` (should flag, score ≥ 30) and
   `corpus/clean/` (should not flag, score < 30). Real-world clean
   code (frameworks, CMS core, validated uploads) matters most for the
   false-positive rate.
2. Run: `python scripts/independent_benchmark.py corpus/ results.json`
3. Publish `results.json` **with the corpus source described** (where
   samples came from, counts, date, ShellHunt version). Numbers without
   a described corpus are not accepted as independent results.
4. Missed samples (false negatives) and flagged clean files (false
   positives) become GitHub issues with a minimal inert reproducer;
   fixes land with regression tests, as the synthetic benchmark fixes
   did in v6.2.0.

## Honest limits

- No corpus proves a scanner catches novel shells; recall on a known
  corpus is a floor, not a guarantee.
- The maintainer does not select, see in advance, or tune against a
  reviewer's corpus before the run; tuning happens after, in public,
  via issues and tests.
