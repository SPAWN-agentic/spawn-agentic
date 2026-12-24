---
name: iterative-calibration
description: >-
  Use when asked to iterate, refine, or calibrate a work product (draft,
  document, code, plan, brief) against a fixed rubric over several passes, with
  a hard stop rule that prevents endless self-editing and wasted tokens.
---
# Iterative Calibration

Improve one work product in measured passes. Score every pass against the same fixed rubric, log the score delta and the exact changes, and stop as soon as the stop rule fires. Keep the loop closed.

## Inputs (confirm before pass 1)
- The work product and its spec or request (what "done" means).
- The hard gates that apply (defaults below; the requester may add gates, and the default gates stay in force).
- Optional overrides: target score, gain threshold, max passes. If none are given, use the defaults.

## Defaults
- Target score: 85 out of 100.
- Gain threshold: 3 points (stop if a pass gains fewer than 3 points).
- Max passes: 4 (pass 0 is the baseline score of the original and does not count).
- Max passes may be lowered by the requester, and may not go above 6.

## Fixed rubric (0-100, same rubric every pass)
Score each dimension as a whole number on its scale. Write one line of evidence per dimension. Keep weights and dimensions the same between passes.

| # | Dimension | Max | 0 = | Max = |
|---|---|---|---|---|
| D1 | Accuracy | 25 | Contains invented, wrong, or unverified facts | Every fact, number, and reference is verified against its source |
| D2 | Completeness vs spec | 20 | Misses required parts | Every requirement in the spec is met |
| D3 | Clarity and structure | 15 | Hard to follow | Leads with the answer, logical order, plain words |
| D4 | Concision | 15 | Padded, repeated, off-scope | No filler, no duplicate content, nothing out of scope |
| D5 | Fitness for the reader | 15 | Wrong audience, tone, or format | Exactly the format, tone, and depth the reader needs |
| D6 | Actionability | 10 | Reader cannot act on it | Next steps, owners, or decisions are explicit |

## Hard gates (pass/fail, checked every pass, independent of score)
- G1 No fabricated facts, data, quotes, or references. Anything not verified is labeled as unverified.
- G2 No safety or approval gate from the spec is removed or weakened.
- G3 No private or out-of-scope data added (secrets, personal data, material from another client or workspace).
- G4 Output format matches the spec (file type, required sections, length limits).
- Any gate added by the requester or by a domain skill.
A failed gate overrides the score: the product is unfinished, whatever its score.

## Procedure
1. Pass 0 (baseline): score the original on D1-D6, check every gate, log the result. Leave the original unedited.
2. Plan: name the 1-3 changes with the largest expected score gain or that fix a failed gate. Gate fixes come first.
3. Edit: make only the planned changes. Keep everything else byte-for-byte.
4. Re-score: score the new version on the same rubric, check every gate, log it.
5. Apply the stop rule. If no stop condition fires, return to step 2.

## Stop rule (check after every pass, first match wins)
1. DONE: all hard gates pass AND score >= target. Stop and deliver.
2. REGRESSION: score dropped or a previously passing gate now fails. Revert to the best prior version, stop, and report why.
3. FLAT: score gain vs the previous pass < gain threshold. Stop and deliver the best version.
4. CAP: max passes reached. Stop and deliver the best version.
5. BLOCKED: a gate cannot be fixed without information or approval you do not have. Stop and ask for exactly what is missing.
Never start another pass after a stop condition fires. Never reset the pass counter on the same request.

## Pass log (required, one row per pass)
| Pass | Score | Delta | Gates (G1-G4...) | Exact changes made | Stop check |
|---|---|---|---|---|---|
| 0 | 62 | - | G1 fail | baseline, no edits | continue |
| 1 | 74 | +12 | all pass | fixed 2 unverified figures; cut duplicate section 3 | continue |
| 2 | 76 | +2 | all pass | tightened intro | FLAT, stop |
(Example values only.)

## Final report (keep short)
- Final verdict: DONE, FLAT, CAP, REGRESSION, or BLOCKED.
- Best version, its score, and gate status.
- Passes used out of max, and total score delta from pass 0.
- Open items: anything still unverified or failing, labeled as such.

## Rules
- Same rubric, same weights, same scorer instructions on every pass. Score honestly; keep the score independent of the target.
- A score does not replace approval. Human approval gates in the spec still apply after DONE.
- If an independent checker is available, they re-score the final version; a gap of more than 10 points means re-check D1 and the gates before delivery.
- Zero emojis in the log and output.
