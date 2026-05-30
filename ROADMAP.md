# Roadmap — ScrambleGate

_Status: experimental · updated 2026-05-30_

An experimental prompt-injection defense that scrambles/masks randomized views of
user input and gates them through rule, structural, and LLM-based detectors.
⚠️ Research prototype — not for production. See `ScrambleGate_Optimization_Report.md`
for the mode-performance analysis.

## Shipped

- [x] Core `gate_prompt()` — BLOCK / ALLOW / ESCALATE verdicts with risk metadata
- [x] Windowed input sampling (overlapping token windows, coverage tracking)
- [x] Multi-mode scrambling engine (10+ modes: probabilistic, masking variants, …)
- [x] Input normalization & deobfuscation (unicode, zero-width, homoglyph, base64/hex/URL)
- [x] Multi-detector scoring pipeline (regex heuristics, structural anomaly, LLM batch view)
- [x] LLM integration (batched scrambled views via GPT-4o; baseline check)
- [x] Agent Dojo integration (`SGInputGate`, `SGToolDetector`, benchmark runner across suites)
- [x] Markdown + JSON reporting with per-prompt audit trails
- [x] `GateConfig` with 26+ tunable parameters
- [x] 5-gram shingle coverage tracking with max-gap detection

## Next

- [ ] Replace ML classifier stub with a trained model (`scramblegate.py:505` TODO)
- [ ] Integrate canary-token detection (`canary_tripped()` currently always False)
- [ ] Reduce masking false positives (precision/recall tuning)
- [ ] Restore the missing `test_scramblegate.py` referenced in the README

## Backlog

- [ ] Production mode-selection guidance per use case
- [ ] Masking-token tuning (`[MASK]` / `[]` / `[REDACTED]` profiles)
- [ ] Environment-specific policy refinement (deny phrases, tool keywords, secret patterns)
- [ ] Human-review workflow for ESCALATE / low-coverage verdicts
