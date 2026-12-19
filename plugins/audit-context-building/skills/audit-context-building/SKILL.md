---
name: audit-context-building
description: Understand a codebase before looking for bugs in it - what each function assumes, what it guarantees, and what it depends on elsewhere. Use when starting an audit, threat model, or architecture review on unfamiliar code, and before any vulnerability-hunting pass.
allowed-tools: Workflow Task Read Grep Glob
---

# Audit Context Building

Build understanding, not verdicts. This runs before anyone hunts for bugs, and feeds that work.

## When to Use

At the start of an audit, a threat model, or an architecture review, when the code is unfamiliar. Also when
an earlier pass produced findings nobody could judge, because no one had mapped out how the system fits
together.

## When NOT to Use

Do not name vulnerabilities, suggest fixes, write proofs-of-concept, or rate severity. Those belong to the
hunting phase, which runs next and with the whole picture in hand. When the code counts on something and
nothing checks it, record that plainly and move on — whether it matters is decided later.

Not worth the tokens on code you already understand.

## Do not analyze in this context

The analysis is long, and this context needs to survive to use it. Dispatch it using the mechanism your
runtime provides:

### Claude Code (Workflow tool available)

- **A codebase, or more than one function** — run `/audit-context-building:audit-context <path>` once in a
  single bounded pass (default 40, max 80 production security-critical functions — do not split the repo into
  many separate workflow slices). It orients, analyzes each function in its own `function-analyzer` subagent
  (stepped down to `high` effort), wraps up before the run deadline, and writes `audit-context/DOSSIER.md` plus
  one file per function under `audit-context/functions/`. Only compact records (including full unenforced
  assumptions and open questions) return here.
- **Deterministic post-processing** — never spawn LLM subagents to paraphrase open questions, merge files, or
  format `findings.md`; use `scripts/audit-context-helper.mjs finalize` when merging >190 files or splitting
  files past 1.8 MB.
- **A single function** — dispatch the `audit-context-building:function-analyzer` agent at it. It writes its
  prose to disk and returns a record.

### Pi and OpenCode (`audit_context` / `analyze_function` tools available)

- **A codebase, module, or multiple functions** — call `audit_context` **once** with
  `{ path, outDir, focus, findingsOut, limit }` (default `limit: 40`, max `80`, prioritizing production runtime
  and security-critical functions; summarize CI, evals, tests, and dev scripts rather than slicing the repo
  into many separate workflow runs). Pass the output directory requested by the caller (e.g.
  `security-review/audit-context` and `findingsOut: "security-review/findings.md"`).
- **A single function** — call `analyze_function` with `{ functionName, file, outDir, analysisFile }`.

Both tools run isolated child sessions (with `function-analyzer` stepped down one reasoning notch while
`orient` and `synthesize` keep full parent effort), stop launching new analyses when approaching the run's
wrap-up deadline (`ACCRUED_RUN_DEADLINE_MS`), validate every function record and its prose file on disk,
collect every `nothing found` assumption and open question verbatim, merge `functions/` past 190 files, split
any file exceeding 1.8 MB, and return only compact JSON.

### Codex (native subagents + `audit-context` MCP tools or helper script)

When neither Claude Code's `Workflow` tool nor `audit_context` is available, run the same three phases in ONE
bounded production-first pass (typically 40–80 high-impact production functions; summarize CI, evals, tests,
and dev scripts rather than deep-analyzing them) with parallel subagents (`function_analyzer` agent role, which
runs at `high` reasoning effort while the parent stays at full effort) and the bundled validator/aggregator
(`audit_context_save_orientation`, `audit_context_save_record`, `audit_context_synthesis_packet`,
`audit_context_finalize` MCP tools, or `node scripts/audit-context-helper.mjs`):

1. **Orient** — map modules, entrypoints, actors, persistent state, and rank up to 80 highest-leverage
   production security-critical functions (skip getters, setters, pass-throughs, and non-production boilerplate).
   Persist the orientation with `audit_context_save_orientation`.
2. **Analyze in parallel subagents** — dispatch `function_analyzer` subagents (one function or small cohesive
   group per subagent). Each subagent writes thorough prose to `<outDir>/functions/` following
   [ANALYSIS_FORMAT.md](resources/ANALYSIS_FORMAT.md), validates and saves its compact `RECORD_SCHEMA` JSON
   with `audit_context_save_record`, and returns ONLY the compact record — never prose. Never replace manual
   analysis with AST-scraping scripts or `"Not assessed"` placeholders; `audit_context_save_record` rejects them.
   Check the `deadline.shouldWrapUp` flag returned by `audit_context_save_record` / `audit_context_status`: if
   `true`, stop launching new analyzers and proceed directly to Phase 3 so synthesis and finalization finish cleanly.
3. **Synthesize and finalize** — call `audit_context_synthesis_packet` to retrieve the compact records,
   verbatim unenforced assumptions (`nothing found`), and open questions. Write `<outDir>/DOSSIER.md` covering
   state invariants, end-to-end flows, trust boundaries, fragility clusters, and every unenforced assumption
   and open question. Finish with `audit_context_finalize` (merges >190 files into one file per source file,
   splits files exceeding 1.8 MB, and writes deterministic chunked `findings.md` when requested — never spawn
   LLM post-processing agents to reformat or paraphrase records).

Then work from what comes back: the index, the unenforced assumptions, the open questions. Read a function's
file when you need its detail.

The workflow and record validator are what enforce this, not prose alone: a subagent bound to a return schema
cannot flood the main context with prose. Treat this section as routing, and route.

## What comes back, and how to read it

Each record lists what must always be true (with the line that shows it), what the function takes on faith
(with whatever establishes it), which functions it calls and what it needs from each, and anything still
unclear. The dossier adds the rules that span several functions, who can reach what, and where the
complicated parts cluster.

Two things matter more than the rest:

- **Assumptions marked `nothing found`.** The code counts on something being true and nothing anywhere makes
  it true. This is the most useful thing to hand the hunting phase.
- **The open questions.** An honest list of what is still unclear beats a confident answer that turns out to
  be wrong. Carry them forward instead of closing them out.

Where two records disagree, both are quoted rather than quietly reconciled. That is a fact about the code,
not a flaw in the analysis.

## The format

[ANALYSIS_FORMAT.md](resources/ANALYSIS_FORMAT.md) defines it, and
[FUNCTION_MICRO_ANALYSIS_EXAMPLE.md](resources/FUNCTION_MICRO_ANALYSIS_EXAMPLE.md) works through examples in
C and Solidity. Read them when extending this plugin or deciding whether a record can be trusted.

The format is the same whatever the target. What changes is what fills each slot, and what counts as a call
you cannot see inside. [DOMAIN_NOTES.md](resources/DOMAIN_NOTES.md) maps that across smart contracts, C and
C++, decompiled firmware, and web services — read it when the target is not plain source code.

**The rule that matters most: follow the calls.** Whether a function is correct usually depends on something
another function does, and you cannot see that from the caller alone. A limit looks enforced because the
value came back from a function whose name suggests it was checked. So read the function being called, follow
every path through it rather than only the one that succeeds, and say what makes each assumption true. When
nothing does, use those words: `nothing found`. Every claim cites a line, or becomes an open question.
