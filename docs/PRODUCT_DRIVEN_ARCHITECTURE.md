# CodeLeash Product-Driven & Customer-Driven Engineering Architecture

> **Core Thesis:** AI coding models optimize for *local prompt completion* (make the code compile, make the unit tests green, close the task fast). Great software requires *global product & operational optimization* (solve the real customer problem, protect the owner's business outcome, survive Day-2 production reality, and stay simple to maintain). CodeLeash bridges this gap deterministically—not by hoping a prompt reminds the model to think broadly, but by structuring **context, gates, critiques, and independent reviews** around the owner and end user.

## 1. Why "Code-Editing MCP" Is Not Enough

When an AI model works on a repository with only file-edit, test, and git tools, four systematic blind spots emerge:

1. **Prompt-Completion Tunnel Vision:** The model takes the literal request at face value instead of asking whether a simpler change, a configuration tweak, or a different UX flow better serves the product owner's actual goal.
2. **Happy-Path Engineering:** Designs focus on the ideal input and mock-friendly unit tests while missing real customer states—empty screens, slow/offline networks, denied permissions, legacy user data from previous releases, or confusing error copy that leaks internal engineering terms.
3. **Day-2 Operational Blindness:** Code works on the developer's interactive terminal but fails in real deployment environments (non-TTY macOS LaunchAgents, missing `PATH`/`JAVA_HOME`/TLS certs, file-descriptor leaks, 60-second client timeouts, non-backward-compatible migrations, or missing rollback paths).
4. **Diff-Only Code Review:** A generic "Code Reviewer" reading only a `git diff` catches syntax bugs and local edge cases, but cannot detect that the change *solves the wrong problem*, *violates a product invariant*, or *over-mocks tests to pass without verifying real behavior*.

CodeLeash is therefore designed as a **Product & Operations Engineering Harness**, not merely a safe file-editing sandbox.

## 2. The 5 Pillars of Product-Driven AI Engineering in CodeLeash

### Pillar 1 — Persistent Product & Operations Charter (`.codeleash/product-charter.md`)
Every repository needs a concise (<400 tokens), version-controlled source of truth answering:
- **Owner North Star:** What business or product outcome matters most?
- **End-User Mental Model:** Who uses this product, what job are they hiring it to do, and what internal concepts must *never* leak to them?
- **Production & Day-2 Reality:** Where does this actually run (LaunchAgent, Cloudflare Workers, Chrome Web Store, iOS App Store, Docker), what are its hard limits (timeouts, quotas, permissions, OS sandboxes), and how are upgrades/rollbacks performed?
- **Non-Negotiable Invariants:** What must *never* break, even under deadline pressure?

CodeLeash's `compile_repo_context()` automatically prioritizes `.codeleash/product-charter.md` (or `.codeleash/charter.md`) at the top of the Per-Repo Context Digest, and `subagent_review_prepare()` injects it into every independent review—so neither the planner nor the reviewer ever operates in a product vacuum. Durable product truths can also be stored via `repo_memory_upsert(category="product", ...)`.

### Pillar 2 — Customer-First Spec & Unhappy-Path Design (`spec_upsert`)
Before planning implementation tasks, `spec_upsert` captures not just technical requirements, but:
- `customer_value`: Concrete value in the end user's mental model.
- `owner_outcome`: The product or business metric/outcome this work advances.
- `unhappy_paths`: Explicit failure/edge states the user will actually encounter (empty state, offline/slow network, denied permission, partial failure, legacy data migration).
- `ops_constraints`: Real-world Day-2 operational boundaries (upgrade compatibility, rollback safety, timeouts, quota/cost limits, observability).
- `acceptance_criteria`: Testable, evidence-backed criteria verified at sign-off (`acceptance_verify`).

### Pillar 3 — Adversarial Pre-Mortem & Simplicity Gate (`critique_record`)
Before writing code on any non-trivial feature or architectural change, `critique_record` forces an adversarial pause:
- `product_alignment_notes`: Why this design truly serves the owner and customer—not just the literal prompt.
- `simpler_alternative_considered`: The simplest alternative (including reuse, config, or zero-code) evaluated before adding complexity.
- `ux_edge_cases`: End-user unhappy paths explicitly checked before coding.
- `ops_readiness_notes`: Upgrade/migration safety, rollback plan, resource limits, and failure observability.
- `pre_mortem`: *"Assume this shipped and caused a real incident 2 weeks later—what are the top concrete ways it failed?"*

When `require_product_ops_rubric=true`, CodeLeash **fails closed** and refuses `decision='approved'` if `product_alignment_notes`, `pre_mortem`, or `ops_readiness_notes` is empty. Even in standard mode, `critique_record` surfaces `blindspot_warnings` and a `product_ops_completeness` matrix so missing perspectives are immediately visible.

### Pillar 4 — Multi-Lens Independent Review (`subagent_review_prepare`)
Before commit or PR creation, `subagent_review_prepare(review_mode="full")` automatically bundles:
1. The repository's **Product & Operations Charter**,
2. The active **Spec** (`customer_value`, `owner_outcome`, `unhappy_paths`, `ops_constraints`) and **Pre-Mortem**,
3. Scoped `.mcp-policy.json` rules, session execution trace, and full `git diff` (including untracked files).

It instructs the independent fresh-context reviewer to audit through **3 mandatory lenses**:
- **Lens 1 — Product Owner & Customer UX:** Does this solve the real goal? Are unhappy paths handled cleanly? Does internal jargon leak to users? Is there a simpler design?
- **Lens 2 — Day-2 Operations & SRE:** Upgrade/migration safety, rollback path, daemon/non-TTY/production env behavior, timeouts/rate-limits/resource leaks, and silent-failure risks.
- **Lens 3 — Security, Correctness & Test Honesty:** SSRF/auth/secrets/race conditions, edge cases, and whether tests verify real behavior instead of over-mocking to turn green.

For UI changes on web or iOS, visual verification tools (`web_screenshot` with desktop/mobile viewports + console/network/broken-image diagnostics, and `xcode_simulator_control`) close the gap between "code compiles" and "what the customer actually sees."

### Pillar 5 — Closed-Loop Blindspot Evolution
Every production bug, user frustration, or review miss becomes permanent institutional memory:
- Tool/harness friction -> `submit_tool_feedback` -> `review_tool_feedback` -> deterministic CodeLeash fix.
- Code/environment/operational blind spots -> `record_bug_lesson` & `repo_memory_upsert(category="product" | "deploy" | "workflow")` -> promoted to fail-closed guards via `promote_memory_to_guard`.

Over time, the harness becomes smarter about *your* products, *your* customers, and *your* operational environment—independent of which LLM client (Gemini, Claude, Cursor, Codex) drives it.

## 3. Recommended End-to-End Product Workflow

1. **Bootstrap the Repo Once:** Copy `templates/product-charter.md` to `.codeleash/product-charter.md` and fill in your 5 product/ops sections (~5 minutes).
2. **Start Non-Trivial Features with Design Review First:** Invoke the built-in MCP prompt `product_design_review(project_dir, goal)` (or ask the agent to run Phase 1–2 before editing). Require `spec_upsert` + `critique_record(require_product_ops_rubric=True)` and review 2–3 concrete options before approving implementation.
3. **Execute Autonomously Within Guardrails:** Once the product/ops direction is approved, let the agent implement with `apply_patch` (Atomic Compliance Gate), `run_verify` / `job_start`, and visual checks (`web_screenshot` / simulator).
4. **Gate Every PR on Multi-Lens Review:** Run `subagent_review_prepare` -> independent reviewer -> `subagent_review_record` -> `git_commit` -> `git_push` -> `github_pr_create`. Never merge to `main` without explicit owner approval.

## 4. Roadmap: Evolving CodeLeash Further

- **Per-Repo Policy Rubric Enforcement:** Allow `.mcp-policy.json` to set `require_product_ops_rubric: true` automatically on feature branches or high-blast-radius paths.
- **Automated Visual Regression Checklists:** Pair `web_screenshot` (desktop + mobile, light + dark) with `acceptance_verify` evidence requirements for frontend repos.
- **Customer-Impact Telemetry:** Track how often Pre-Mortem findings and Multi-Lens reviews catch product/ops blind spots before merge alongside existing token-savings and churn telemetry.
