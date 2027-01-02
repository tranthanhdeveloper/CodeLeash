# Product & Operations Charter

> Keep this file concise (<400 words). CodeLeash auto-injects it into planning (`repo_context_get`) and independent reviews (`subagent_review_prepare`) so every design and code review is anchored in owner goals, customer UX, and Day-2 operational reality.

## 1. Owner North Star & Business Goal
- **Primary outcome:** What measurable result makes this product succeed?
- **Monetization / sustainability model:** (e.g., open-source, freemium, BYO cloud, SaaS)

## 2. Target Customer & UX Principles
- **Who uses this:** Describe the real end user and their job-to-be-done.
- **Mental model rules:** What internal engineering concepts must NEVER leak into UI copy or flows?
- **Critical unhappy paths:** Empty states, offline/slow networks, permission denials, upgrades from older versions.

## 3. Production & Day-2 Operational Reality
- **Runtime environment:** (e.g., macOS LaunchAgent, Cloudflare Workers, Chrome MV3, iOS App Store, Docker)
- **Hard operational limits:** Timeouts, quotas, memory/FD caps, rate limits, non-TTY execution, store review rules.
- **Deploy & rollback path:** How releases ship and how to revert safely if something breaks.

## 4. Non-Negotiable Invariants ("Must Never Break")
- List 3-5 invariants (e.g., zero external Python dependencies, strict localhost-only SSRF boundary, backward-compatible SQLite migrations, no silent data loss).
