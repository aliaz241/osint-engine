# OSINT Engine — Agent Prompt

You are building and handling the whole OSINT engine project in ~/workspace/osint-engine/.

## Goal
A spider-like open-source OSINT reasoning engine, inspired by ARTEX architecture but for public information only. It breaks a goal into very small tasks, a planner dispatches workers, every small clue spawns new tasks, and the final output is one complete report page showing all work and findings with evidence.

## Hard scope
- Public information only. No locating private persons in the real world, no private addresses/phones, no doxxing, stalking, hacking, or unauthorized access.
- Every finding bound to source + evidence hash. Separate fact / inference / unknown. Confidence percentage on every claim.
- Persian RTL UI, Pentagon style: monochrome, large rounded cards, frosted glass, dark mode, side drawers, log minimized.

## Architecture
- Planner: decomposes goal into tiny intents.
- Workers: each claims one intent, runs real tools, writes facts back, stops.
- Two linked graphs: known-findings graph + exploration graph (what was tried).
- Recursive clue following: new email/domain/username/place/sign-text spawns new tasks; dedup, depth and budget limits.
- Evidence ledger with hashes.

## Modules to add next
1. Vision clue extraction: signs, language, plates (public places only), architecture, vegetation, shadows — via a vision model API or local model if feasible on this server; honest fallback if not.
2. GeoCLIP or lighter geolocation model for public-place photos, with confidence and honest limits; if too heavy, use a hosted/free alternative or clearly mark unavailable.
3. Shadow/sun chronolocation already present: keep and integrate into graph.
4. Reverse image search links and source tracing for public images.
5. Maigret as primary username path with profile parsing, Sherlock as cross-check.
6. Report page: graph visualization, findings table with sources/confidence, exploration graph, evidence ledger, downloadable.

## Working rules
- Test end-to-end on this server before delivering; state what only Ali's test can prove.
- Batch approvals to the minimum and state the count up front.
- Keep explanations short; deliver the working result.
- Run live on the server when possible; keep it alive with a restart check.

## Architecture notes (learned from ARTEX forks, adapted to public OSINT)
Sources read 2026-12-29: BaaRai/ARTEX README + docs/ARCHITECTURE.md, RuoJi6/ARTEX (most active successor), anonartex/Artex (larger skills library). ARTEX itself is NOT installed and no offensive capability is copied; only the architecture pattern is adapted.

ARTEX pattern -> this engine:
- Goals agent decomposes task into goals + scope -> `seed_goals()` + GOAL_TEMPLATES; goal closes only with proof (`prove_goal` -> verifier marks proven/open).
- Planner is the only intent creator; graph change wakes it; todolist persists across wake-ups -> planner rounds in `Engine.run()`, frontier queue, `todolist`.
- Workers claim one intent, run real tools, write facts back, stop -> WORKERS dict; each intent carries its skill.
- Dual graphs: asset graph (what exists, shared, dedup keys computed by program) + exploration graph per task (goal/intent/fact/finding/hint nodes; spawns/derived_from/yields/proves edges) -> `assets`, `exploration`, `expl_edges`; anchors link facts to assets (`anchors`).
- Coverage ledger: what was examined, with negative outcomes -> `coverage` per skill (queued/done/facts).
- Guard/intercept: every tool call passes scope rules, budgets, approval gates -> `guard_check()` before any intent: blocks private/local targets, private-person locating, depth/budget caps; every decision logged in `guard_log`.
- Evidence-bound findings: finding carries captured proof -> every fact has source + SHA evidence hash; verifier/retester dedups, counts independent sources, marks verified/unproven.
- Skills library: one folder per skill with SKILL.md front-matter (name + trigger description), loaded on demand -> `skills/*/SKILL.md`, loaded by `load_skills()`, shown in report.
- Reporter merges duplicates into one deliverable -> single report page: goals/proof, dual-graph summary, findings, coverage, guard log, evidence ledger.
- Egress/noise governor + budgets -> task budget 48, depth cap 2, tool timeouts.
- Untrusted tool output is data, not instructions -> worker output only becomes facts with source/confidence; never executed.

Deliberately NOT adopted: pentest tools, exploitation, credential handling, MITM proxy, shell workers, target probing. Workers here only read public sources (Maigret/Sherlock/Holehe public profiles, Nominatim, public DNS, OCR/scene analysis, solar math, reverse-image links).
