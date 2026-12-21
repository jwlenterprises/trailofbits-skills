// Pi extension for audit-context-building (ACC-1297).
// Brings Claude Code's 3-phase Orient -> parallel isolated Analyze -> Synthesize workflow
// directly to Pi:
//   - `audit_context`: full 3-phase workflow with isolated child `pi` runs per phase/function,
//     strict RECORD_SCHEMA + on-disk prose verification, deterministic "nothing found" &
//     open-questions aggregation, >190-file merging, and optional findings.md output.
//   - `analyze_function`: single-function isolated `function-analyzer` child `pi` run.
//
// Token accounting: sums every child assistant message's usage and returns it on the tool
// result's `usage` field so Pi persists it on the `toolResult` message and accrued's `pi-acp`
// includes 100% of subagent tokens in `result.json`.
// Transcripts: writes each child session under `<parentSessionDir>/subagents/` so accrued
// archives and uploads every subagent transcript alongside the parent session.
// Zero third-party imports: Node 24 built-ins + ../skills/audit-context-building/scripts/audit-context-lib.mjs.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildAnalyzePrompt,
  buildFunctionAnalyzerSystemPrompt,
  buildOrientPrompt,
  buildSynthesisPacket,
  buildSynthesizePrompt,
  DEFAULT_LIMIT,
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_FUNCTION_FILES,
  defaultStateDir,
  extractJsonObject,
  finalizeAuditOutputs,
  getDeadlineState,
  MAX_LIMIT,
  safeInsideCwd,
  saveOrientation,
  saveRecord,
  slug,
  stepDownEffort,
  validateOrientation,
  validateRecord,
  validateSynthesis,
} from "../skills/audit-context-building/scripts/audit-context-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHILD_EXTENSION = join(HERE, "child-structured-output.ts");
const SUBMIT_TOOL_BY_PHASE = {
  orient: "submit_orientation",
  analyze: "submit_record",
  synthesize: "submit_synthesis",
} as const;

const DEFAULT_CONCURRENCY = 2;
const MAX_CONCURRENCY = 4;
const CHILD_KILL_GRACE_MS = 3_000;
const ORIENT_TIMEOUT_MS = 15 * 60 * 1000;
const ANALYZE_TIMEOUT_MS = 10 * 60 * 1000;
const SYNTHESIZE_TIMEOUT_MS = 20 * 60 * 1000;
const SYNTHESIS_FLOOR_MS = 5 * 60 * 1000;

type UsageCost = {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  total: number;
};

type Usage = {
  input: number;
  output: number;
  reasoning: number;
  cacheRead: number;
  cacheWrite: number;
  totalTokens: number;
  cost: UsageCost;
};

type ToolContext = {
  readonly cwd?: string;
  readonly model?: { readonly provider?: string; readonly id?: string };
  readonly thinkingLevel?: string;
  readonly sessionManager?: {
    getSessionDir?(): string | undefined;
  };
};

type ToolUpdate = (partial: {
  readonly content: readonly { readonly type: "text"; readonly text: string }[];
  readonly details: Record<string, unknown>;
}) => void;

type PiExtensionAPI = {
  registerTool(tool: {
    readonly name: string;
    readonly label: string;
    readonly description: string;
    readonly promptSnippet?: string;
    readonly promptGuidelines?: readonly string[];
    readonly parameters: Record<string, unknown>;
    readonly execute: (
      toolCallId: string,
      params: Record<string, unknown>,
      signal: AbortSignal | undefined,
      onUpdate: ToolUpdate | undefined,
      ctx: ToolContext,
    ) => Promise<{
      readonly content: readonly { readonly type: "text"; readonly text: string }[];
      readonly details: Record<string, unknown>;
      readonly usage?: Usage;
      readonly isError?: boolean;
    }>;
  }): void;
};

function emptyUsage(): Usage {
  return {
    input: 0,
    output: 0,
    reasoning: 0,
    cacheRead: 0,
    cacheWrite: 0,
    totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
  };
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0;
}

function addUsage(target: Usage, raw: unknown): void {
  if (typeof raw !== "object" || raw === null) return;
  const u = raw as Record<string, unknown>;
  const input = num(u["input"]);
  const output = num(u["output"]);
  const reasoning = num(u["reasoning"]);
  const cacheRead = num(u["cacheRead"]);
  const cacheWrite = num(u["cacheWrite"]);
  target.input += input;
  target.output += output;
  target.reasoning += reasoning;
  target.cacheRead += cacheRead;
  target.cacheWrite += cacheWrite;
  target.totalTokens +=
    num(u["totalTokens"]) || input + output + cacheRead + cacheWrite;
  const rawCost = u["cost"];
  if (typeof rawCost === "object" && rawCost !== null) {
    const c = rawCost as Record<string, unknown>;
    target.cost.input += num(c["input"]);
    target.cost.output += num(c["output"]);
    target.cost.cacheRead += num(c["cacheRead"]);
    target.cost.cacheWrite += num(c["cacheWrite"]);
    target.cost.total += num(c["total"]);
  }
}

function resolvePiInvocation(args: readonly string[]): {
  readonly command: string;
  readonly args: string[];
} {
  const envCli = process.env["ACCRUED_PI_CLI"];
  if (envCli && existsSync(envCli)) {
    return { command: process.execPath, args: [envCli, ...args] };
  }
  const script = process.argv[1];
  if (script && !script.startsWith("/$bunfs/") && existsSync(script)) {
    return { command: process.execPath, args: [script, ...args] };
  }
  return { command: "pi", args: [...args] };
}

function parentSessionDir(ctx: ToolContext): string | undefined {
  const fromManager = ctx.sessionManager?.getSessionDir?.();
  if (typeof fromManager === "string" && fromManager.trim() !== "") {
    return fromManager;
  }
  const fromEnv = process.env["ACCRUED_PI_SESSION_DIR"];
  return fromEnv && fromEnv.trim() !== "" ? fromEnv : undefined;
}

function resolveModelSpec(ctx: ToolContext): string | undefined {
  if (ctx.model?.provider && ctx.model?.id) {
    return `${ctx.model.provider}/${ctx.model.id}`;
  }
  const envModel = process.env["ACCRUED_PI_MODEL"];
  return envModel && envModel.trim() !== "" ? envModel : undefined;
}

/** Read supported thinking levels from Pi's agent-dir models.json so step-down never picks an invalid level. */
async function supportedThinkingLevels(): Promise<string[] | null> {
  const agentDir = process.env["ACCRUED_PI_AGENT_DIR"];
  if (!agentDir || agentDir.trim() === "") return null;
  const modelsPath = join(agentDir, "models.json");
  if (!existsSync(modelsPath)) return null;
  try {
    const raw = JSON.parse(await readFile(modelsPath, "utf8")) as {
      providers?: Record<
        string,
        { models?: { thinkingLevelMap?: Record<string, unknown> }[] }
      >;
    };
    for (const provider of Object.values(raw.providers ?? {})) {
      for (const model of provider.models ?? []) {
        const map = model.thinkingLevelMap;
        if (map && typeof map === "object") {
          return Object.entries(map)
            .filter(([, value]) => typeof value === "string" && value.trim() !== "")
            .map(([level]) => level);
        }
      }
    }
  } catch {
    return null;
  }
  return null;
}

async function resolveAnalyzeThinking(
  ctx: ToolContext,
  override?: string,
): Promise<string | undefined> {
  if (typeof override === "string" && override.trim() !== "") {
    return override.trim();
  }
  const parentLevel = ctx.thinkingLevel;
  if (!parentLevel || parentLevel.trim() === "") return undefined;
  const supported = await supportedThinkingLevels();
  return stepDownEffort(parentLevel, supported) ?? parentLevel;
}

function clampChildTimeout(defaultMs: number, phase: "orient" | "analyze" | "synthesize"): number {
  const deadline = getDeadlineState();
  if (!deadline.hasDeadline || deadline.remainingMs === null) return defaultMs;
  const reserve = phase === "synthesize" ? 30_000 : SYNTHESIS_FLOOR_MS;
  const budget = Math.max(30_000, deadline.remainingMs - reserve);
  return Math.min(defaultMs, budget);
}

function extractFinalAssistantText(messages: readonly Record<string, unknown>[]): string {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg?.["role"] !== "assistant") continue;
    const content = msg["content"];
    if (!Array.isArray(content)) continue;
    const texts: string[] = [];
    for (const part of content) {
      if (
        typeof part === "object" &&
        part !== null &&
        (part as Record<string, unknown>)["type"] === "text" &&
        typeof (part as Record<string, unknown>)["text"] === "string"
      ) {
        texts.push((part as Record<string, unknown>)["text"] as string);
      }
    }
    if (texts.length > 0) return texts.join("\n");
  }
  return "";
}

type ChildRunOptions = {
  readonly phase: "orient" | "analyze" | "synthesize";
  readonly label: string;
  readonly prompt: string;
  readonly systemPrompt?: string;
  readonly thinkingLevel?: string;
  readonly tools: readonly string[];
  readonly cwd: string;
  readonly stateDir: string;
  readonly ctx: ToolContext;
  readonly signal: AbortSignal | undefined;
  readonly timeoutMs: number;
};

type ChildRunResult = {
  readonly data: unknown;
  readonly usage: Usage;
  readonly error: string | undefined;
  readonly rawText: string;
};

async function runPiChild(opts: ChildRunOptions): Promise<ChildRunResult> {
  const usage = emptyUsage();
  if (opts.signal?.aborted) {
    return { data: null, usage, error: "cancelled before start", rawText: "" };
  }

  const scratchRoot = join(opts.stateDir, "tmp");
  await mkdir(scratchRoot, { recursive: true });
  const runDir = await mkdtemp(join(scratchRoot, `${opts.phase}-`));
  const outFile = join(runDir, "output.json");
  let promptFile: string | undefined;

  try {
    const effectiveTools = [...new Set([...opts.tools, SUBMIT_TOOL_BY_PHASE[opts.phase]])];
    const args: string[] = [
      "--mode",
      "json",
      "-p",
      "--offline",
      "--no-approve",
      "--no-extensions",
      "--no-mcp",
      "--no-skills",
      "--no-prompt-templates",
      "--no-themes",
      "--no-context-files",
      "--extension",
      CHILD_EXTENSION,
      "--tools",
      effectiveTools.join(","),
    ];

    const accruedExt = process.env["ACCRUED_PI_EXTENSION"];
    if (accruedExt && existsSync(accruedExt)) {
      args.push("--extension", accruedExt);
    }
    const effortField = process.env["ACCRUED_PI_EFFORT_FIELD"];
    if (effortField && effortField.trim() !== "") {
      args.push(`--effort-field=${effortField}`);
    }
    const agentDir = process.env["ACCRUED_PI_AGENT_DIR"];
    if (agentDir && agentDir.trim() !== "") {
      args.push("--agent-dir", agentDir);
    }

    const baseSessionDir = parentSessionDir(opts.ctx);
    if (baseSessionDir) {
      const subDir = join(baseSessionDir, "subagents");
      await mkdir(subDir, { recursive: true });
      args.push("--session-dir", subDir);
    } else {
      args.push("--no-session");
    }

    const modelSpec = resolveModelSpec(opts.ctx);
    if (modelSpec) args.push("--model", modelSpec);
    const thinking = opts.thinkingLevel ?? opts.ctx.thinkingLevel;
    if (thinking && thinking.trim() !== "") {
      args.push("--thinking", thinking);
    }

    if (opts.systemPrompt && opts.systemPrompt.trim() !== "") {
      promptFile = join(runDir, "system.md");
      await writeFile(promptFile, opts.systemPrompt, "utf8");
      args.push("--append-system-prompt", promptFile);
    }

    // Deliver the prompt on piped stdin rather than CLI argv so large synthesis prompts
    // (70–80+ function records, >128 KiB) never overflow Linux MAX_ARG_STRLEN (`spawn E2BIG`) (ACC-1306).
    const invocation = resolvePiInvocation(args);
    const messages: Record<string, unknown>[] = [];
    let stderr = "";
    let lastErrorMessage: string | undefined;

    const outcome = await new Promise<{ code: number | null; signal: string | null; timedOut: boolean }>(
      (resolveExit) => {
        let child: ReturnType<typeof spawn>;
        try {
          child = spawn(invocation.command, invocation.args, {
            cwd: opts.cwd,
            env: {
              ...process.env,
              AUDIT_CONTEXT_PHASE: opts.phase,
              AUDIT_CONTEXT_OUT_FILE: outFile,
              AUDIT_CONTEXT_CWD: opts.cwd,
            },
            stdio: ["pipe", "pipe", "pipe"],
            detached: process.platform !== "win32",
          });
        } catch (err) {
          lastErrorMessage = err instanceof Error ? err.message : String(err);
          resolveExit({ code: 1, signal: null, timedOut: false });
          return;
        }

        child.stdin?.on("error", () => {
          // Ignore EPIPE if the child exits before finishing reading stdin.
        });
        child.stdin?.end(opts.prompt, "utf8");

        let buffer = "";
        let timedOut = false;
        let killTimer: ReturnType<typeof setTimeout> | undefined;

        const stopChild = () => {
          const pid = child.pid;
          if (pid === undefined) return;
          try {
            if (process.platform !== "win32") process.kill(-pid, "SIGTERM");
            else child.kill("SIGTERM");
          } catch {
            // already exited
          }
          killTimer ??= setTimeout(() => {
            try {
              if (process.platform !== "win32") process.kill(-pid, "SIGKILL");
              else child.kill("SIGKILL");
            } catch {
              // already exited
            }
          }, CHILD_KILL_GRACE_MS);
          killTimer.unref?.();
        };

        const onAbort = () => stopChild();
        opts.signal?.addEventListener("abort", onAbort, { once: true });

        const timeout = setTimeout(() => {
          timedOut = true;
          stopChild();
        }, opts.timeoutMs);
        timeout.unref?.();

        const handleLine = (line: string) => {
          const trimmed = line.trim();
          if (!trimmed) return;
          let event: Record<string, unknown>;
          try {
            event = JSON.parse(trimmed) as Record<string, unknown>;
          } catch {
            return;
          }
          if (event["type"] === "message_end" && typeof event["message"] === "object" && event["message"] !== null) {
            const msg = event["message"] as Record<string, unknown>;
            messages.push(msg);
            if (msg["role"] === "assistant" || msg["role"] === "toolResult") {
              addUsage(usage, msg["usage"]);
            }
            if (msg["role"] === "assistant" && typeof msg["errorMessage"] === "string") {
              lastErrorMessage = msg["errorMessage"];
            }
          }
        };

        child.stdout.on("data", (chunk: Buffer) => {
          buffer += chunk.toString("utf8");
          let nl = buffer.indexOf("\n");
          while (nl !== -1) {
            handleLine(buffer.slice(0, nl));
            buffer = buffer.slice(nl + 1);
            nl = buffer.indexOf("\n");
          }
        });
        child.stderr.on("data", (chunk: Buffer) => {
          stderr = (stderr + chunk.toString("utf8")).slice(-4000);
        });

        child.once("error", (err) => {
          clearTimeout(timeout);
          if (killTimer) clearTimeout(killTimer);
          opts.signal?.removeEventListener("abort", onAbort);
          lastErrorMessage = err.message;
          resolveExit({ code: 1, signal: null, timedOut });
        });

        child.once("close", (code, sig) => {
          if (buffer.trim()) handleLine(buffer);
          clearTimeout(timeout);
          if (killTimer) clearTimeout(killTimer);
          opts.signal?.removeEventListener("abort", onAbort);
          resolveExit({ code, signal: sig, timedOut });
        });
      },
    );

    const rawText = extractFinalAssistantText(messages);
    if (existsSync(outFile)) {
      const parsed = JSON.parse(await readFile(outFile, "utf8"));
      return { data: parsed, usage, error: undefined, rawText };
    }

    if (opts.signal?.aborted) {
      return { data: null, usage, error: "cancelled", rawText };
    }
    if (outcome.timedOut) {
      return {
        data: null,
        usage,
        error: `subagent "${opts.label}" timed out after ${Math.round(opts.timeoutMs / 1000)}s`,
        rawText,
      };
    }

    // Fallback: if the model emitted valid structured JSON in its final text without calling
    // the terminating submit tool, accept it only if it passes full schema + on-disk validation.
    const fallback = extractJsonObject(rawText);
    if (fallback !== null) {
      const errors =
        opts.phase === "orient"
          ? validateOrientation(fallback)
          : opts.phase === "synthesize"
            ? await validateSynthesis(fallback, { cwd: opts.cwd, checkFile: true })
            : await validateRecord(fallback, { cwd: opts.cwd, checkFile: true });
      if (errors.length === 0) {
        return { data: fallback, usage, error: undefined, rawText };
      }
      return {
        data: null,
        usage,
        error: `subagent "${opts.label}" did not call submit tool and fallback JSON failed validation: ${errors.join("; ")}`,
        rawText,
      };
    }

    return {
      data: null,
      usage,
      error:
        lastErrorMessage ??
        (stderr.trim() ||
          `subagent "${opts.label}" exited (${String(outcome.code ?? outcome.signal)}) without submitting structured output`),
      rawText,
    };
  } finally {
    await rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

async function mapConcurrent<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  const out = new Array<R>(items.length);
  let cursor = 0;
  await Promise.all(
    Array.from({ length: limit }, async () => {
      while (cursor < items.length) {
        const idx = cursor++;
        out[idx] = await fn(items[idx] as T, idx);
      }
    }),
  );
  return out;
}

export default function auditContextPiExtension(pi: PiExtensionAPI): void {
  pi.registerTool({
    name: "audit_context",
    label: "Audit Context Workflow",
    description:
      "Run the full 3-phase audit-context-building workflow in isolated subagent sessions: (1) Orient and rank critical functions, (2) Analyze each function in its own context window writing prose to <outDir>/functions/ and returning only compact RECORD_SCHEMA JSON, (3) Synthesize cross-function invariants and unenforced assumptions into <outDir>/DOSSIER.md.",
    promptSnippet:
      "Run the isolated Orient -> per-function Analyze -> Synthesize audit-context workflow",
    promptGuidelines: [
      "Always call audit_context instead of analyzing multiple functions inline in the main context window.",
      "Run ONE bounded audit_context pass (default 40, max 80 production security-critical functions) rather than splitting the repository into many separate workflow slices.",
      "Pass outDir matching where the prompt asks for audit-context/ (e.g. 'security-review/audit-context') and findingsOut if a findings.md summary is requested.",
    ],
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: 'Target directory or repository root to analyze (default: ".")',
        },
        focus: {
          type: "string",
          description: "Optional subsystem/module focus to scope this pass",
        },
        outDir: {
          type: "string",
          description: 'Output directory for DOSSIER.md and functions/ (default: "audit-context")',
        },
        findingsOut: {
          type: "string",
          description:
            'Optional path to write deterministic findings.md of unenforced assumptions and open questions (e.g. "security-review/findings.md")',
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_LIMIT,
          description: `Max functions to analyze in this pass (default: ${DEFAULT_LIMIT}, max: ${MAX_LIMIT})`,
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: MAX_CONCURRENCY,
          description: `Parallel function-analyzer workers (default: ${DEFAULT_CONCURRENCY}, max: ${MAX_CONCURRENCY})`,
        },
        subagentThinking: {
          type: "string",
          description:
            "Optional thinking level override for function-analyzer workers (default: stepped down one notch from parent effort while orient/synthesize stay at full parent effort)",
        },
      },
    },
    async execute(_toolCallId, params, signal, onUpdate, ctx) {
      const cwd = ctx.cwd ?? process.cwd();
      const root =
        typeof params["path"] === "string" && params["path"].trim() !== ""
          ? params["path"].trim()
          : ".";
      const focus =
        typeof params["focus"] === "string" && params["focus"].trim() !== ""
          ? params["focus"].trim()
          : null;
      const outDir =
        typeof params["outDir"] === "string" && params["outDir"].trim() !== ""
          ? params["outDir"].trim()
          : "audit-context";
      const findingsOut =
        typeof params["findingsOut"] === "string" && params["findingsOut"].trim() !== ""
          ? params["findingsOut"].trim()
          : null;
      const requestedLimit =
        typeof params["limit"] === "number" && Number.isInteger(params["limit"])
          ? params["limit"]
          : DEFAULT_LIMIT;
      const limit = Math.max(1, Math.min(requestedLimit, MAX_LIMIT));
      const requestedConc =
        typeof params["concurrency"] === "number" && Number.isInteger(params["concurrency"])
          ? params["concurrency"]
          : DEFAULT_CONCURRENCY;
      const concurrency = Math.max(1, Math.min(requestedConc, MAX_CONCURRENCY));

      const subagentThinkingOverride =
        typeof params["subagentThinking"] === "string" && params["subagentThinking"].trim() !== ""
          ? params["subagentThinking"].trim()
          : undefined;
      const analyzeThinking = await resolveAnalyzeThinking(ctx, subagentThinkingOverride);

      // Verify paths stay inside cwd before launching any subagent.
      const absOutDir = safeInsideCwd(cwd, outDir, "outDir");
      if (findingsOut) safeInsideCwd(cwd, findingsOut, "findingsOut");
      await mkdir(join(absOutDir, "functions"), { recursive: true });
      const stateDir = await defaultStateDir(cwd, outDir);
      await mkdir(stateDir, { recursive: true });

      const totalUsage = emptyUsage();
      const progress = (text: string, details: Record<string, unknown> = {}) => {
        onUpdate?.({ content: [{ type: "text", text }], details });
      };

      // Phase 1: Orient (runs at full parent reasoning effort)
      progress(`Phase 1/3 (Orient): mapping ${root}${focus ? ` (focus: ${focus})` : ""}...`, {
        phase: "orient",
      });
      const orientPrompt = `${buildOrientPrompt({ root, focus, maxCandidates: MAX_LIMIT })}

When finished, call the \`submit_orientation\` tool with the structured JSON object.`;
      const orientRes = await runPiChild({
        phase: "orient",
        label: focus ?? root,
        prompt: orientPrompt,
        thinkingLevel: ctx.thinkingLevel,
        tools: ["read", "grep", "find", "ls"],
        cwd,
        stateDir,
        ctx,
        signal,
        timeoutMs: clampChildTimeout(ORIENT_TIMEOUT_MS, "orient"),
      });
      addUsage(totalUsage, orientRes.usage);

      if (!orientRes.data || orientRes.error) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                { error: orientRes.error ?? "Orientation produced no output", root },
                null,
                2,
              ),
            },
          ],
          details: { phase: "orient", error: orientRes.error },
          usage: totalUsage,
          isError: true,
        };
      }

      const orientation = orientRes.data as {
        language?: string;
        modules: unknown[];
        entrypoints: unknown[];
        actors: unknown[];
        state: unknown[];
        candidates: { name: string; file: string; why: string }[];
      };
      await saveOrientation(stateDir, orientation);

      const selected = orientation.candidates.slice(0, limit);
      const dropped = orientation.candidates.slice(limit);

      // Phase 2: Analyze (parallel isolated workers, stepped-down effort, deadline-aware wrap-up)
      progress(
        `Phase 2/3 (Analyze): oriented ${orientation.modules.length} modules, ${orientation.candidates.length} candidates; analyzing top ${selected.length} (concurrency ${concurrency}${analyzeThinking ? `, thinking ${analyzeThinking}` : ""})...`,
        { phase: "analyze", total: selected.length, completed: 0, analyzeThinking },
      );

      const systemPrompt = await buildFunctionAnalyzerSystemPrompt();
      const systemContext = {
        language: orientation.language,
        actors: orientation.actors,
        entrypoints: orientation.entrypoints,
        state: orientation.state,
      };

      let completed = 0;
      const failures: { function: string; file: string; error: string }[] = [];
      const skippedForDeadline: string[] = [];
      let deadlineWrapReason: string | null = null;

      await mapConcurrent(selected, concurrency, async (candidate, index) => {
        if (signal?.aborted) return;
        const dl = getDeadlineState();
        if (dl.shouldWrapUp) {
          deadlineWrapReason ??= dl.reason;
          skippedForDeadline.push(`${candidate.name} (${candidate.file})`);
          return;
        }
        const analysisFile = `${outDir}/functions/${String(index + 1).padStart(2, "0")}-${slug(candidate.name)}.md`;
        const analyzePrompt = `${buildAnalyzePrompt({
          candidate,
          root,
          analysisFile,
          systemContext,
        })}

After writing ${analysisFile}, call the \`submit_record\` tool with the compact RECORD_SCHEMA JSON.`;
        const res = await runPiChild({
          phase: "analyze",
          label: candidate.name,
          prompt: analyzePrompt,
          systemPrompt,
          thinkingLevel: analyzeThinking,
          tools: ["read", "write", "edit", "grep", "find", "ls"],
          cwd,
          stateDir,
          ctx,
          signal,
          timeoutMs: clampChildTimeout(ANALYZE_TIMEOUT_MS, "analyze"),
        });
        addUsage(totalUsage, res.usage);
        completed++;
        if (res.data && !res.error) {
          await saveRecord(stateDir, res.data, { cwd, checkFile: true });
        } else {
          failures.push({
            function: candidate.name,
            file: candidate.file,
            error: res.error ?? "analysis failed",
          });
        }
        progress(
          `Phase 2/3 (Analyze): ${completed}/${selected.length} done (${failures.length} failed${skippedForDeadline.length ? `, ${skippedForDeadline.length} skipped for deadline` : ""})`,
          {
            phase: "analyze",
            total: selected.length,
            completed,
            failed: failures.length,
            skippedForDeadline: skippedForDeadline.length,
          },
        );
      });

      const packet = await buildSynthesisPacket(stateDir);
      if (packet.analyzedCount === 0) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  error: "Every function analysis failed.",
                  root,
                  failures,
                  skippedForDeadline,
                  deadlineWrapReason,
                },
                null,
                2,
              ),
            },
          ],
          details: { phase: "analyze", failures, skippedForDeadline, deadlineWrapReason },
          usage: totalUsage,
          isError: true,
        };
      }

      // Phase 3: Synthesize (runs at full parent reasoning effort)
      progress(
        `Phase 3/3 (Synthesize): building ${outDir}/DOSSIER.md from ${packet.analyzedCount} function records...`,
        { phase: "synthesize", analyzed: packet.analyzedCount },
      );

      const synthPrompt = `${buildSynthesizePrompt({ root, outDir, packet, skippedForDeadline })}

After writing ${outDir}/DOSSIER.md, call the \`submit_synthesis\` tool with the structured summary.`;
      const synthRes = await runPiChild({
        phase: "synthesize",
        label: "dossier",
        prompt: synthPrompt,
        thinkingLevel: ctx.thinkingLevel,
        tools: ["read", "write", "edit", "grep", "find", "ls"],
        cwd,
        stateDir,
        ctx,
        signal,
        timeoutMs: clampChildTimeout(SYNTHESIZE_TIMEOUT_MS, "synthesize"),
      });
      addUsage(totalUsage, synthRes.usage);

      const finalized = await finalizeAuditOutputs(cwd, outDir, stateDir, {
        maxFiles: DEFAULT_MAX_FUNCTION_FILES,
        maxBytes: DEFAULT_MAX_FILE_BYTES,
        findingsOut,
      });

      const synthesis = (synthRes.data ?? {}) as {
        dossierFile?: string;
        trustBoundaries?: unknown[];
        fragilityClusters?: unknown[];
        unresolved?: unknown[];
      };

      const summary = {
        root,
        focus,
        dossier: synthesis.dossierFile ?? `${outDir}/DOSSIER.md`,
        dossierFiles: finalized.dossierFiles,
        synthesisError: synthRes.error ?? null,
        findingsWritten: finalized.findingsWritten,
        findingsFiles: finalized.findingsFiles,
        functionsMerged: finalized.functions.merged,
        functionFileCount: finalized.functions.afterCount,
        analyzeThinking: analyzeThinking ?? null,
        deadlineWrapReason,
        skippedForDeadline,
        analyzed: finalized.packet.records.map(
          (r: { function: string; file: string; analysisFile: string }) => ({
            function: r.function,
            file: r.file,
            analysis: r.analysisFile,
          }),
        ),
        failedAnalyses: failures,
        notAnalyzed: dropped.map((c) => `${c.name} (${c.file})`),
        trustBoundaries: synthesis.trustBoundaries ?? [],
        fragilityClusters: synthesis.fragilityClusters ?? [],
        unenforcedAssumptions: finalized.packet.unenforcedAssumptions,
        openQuestions: finalized.packet.openQuestions,
        unresolved: synthesis.unresolved ?? [],
      };

      return {
        content: [{ type: "text", text: JSON.stringify(summary, null, 2) }],
        details: summary,
        usage: totalUsage,
        isError: false,
      };
    },
  });

  pi.registerTool({
    name: "analyze_function",
    label: "Analyze Function",
    description:
      "Dispatch an isolated function-analyzer subagent on a single function. Writes full prose analysis to analysisFile and returns only the compact RECORD_SCHEMA JSON.",
    promptSnippet: "Analyze a single function in an isolated subagent session",
    parameters: {
      type: "object",
      required: ["functionName", "file"],
      properties: {
        functionName: { type: "string" },
        file: { type: "string" },
        why: { type: "string" },
        root: { type: "string" },
        outDir: { type: "string" },
        analysisFile: { type: "string" },
        systemContext: { type: "string" },
      },
    },
    async execute(_toolCallId, params, signal, _onUpdate, ctx) {
      const cwd = ctx.cwd ?? process.cwd();
      const functionName = String(params["functionName"] ?? "");
      const file = String(params["file"] ?? "");
      const why =
        typeof params["why"] === "string" && params["why"].trim() !== ""
          ? params["why"]
          : "requested directly";
      const root =
        typeof params["root"] === "string" && params["root"].trim() !== ""
          ? params["root"]
          : ".";
      const outDir =
        typeof params["outDir"] === "string" && params["outDir"].trim() !== ""
          ? params["outDir"]
          : "audit-context";
      const analysisFile =
        typeof params["analysisFile"] === "string" && params["analysisFile"].trim() !== ""
          ? params["analysisFile"]
          : `${outDir}/functions/${slug(functionName)}.md`;
      safeInsideCwd(cwd, analysisFile, "analysisFile");
      await mkdir(dirname(resolve(cwd, analysisFile)), { recursive: true });
      const stateDir = await defaultStateDir(cwd, outDir);
      await mkdir(stateDir, { recursive: true });

      const systemPrompt = await buildFunctionAnalyzerSystemPrompt();
      const analyzePrompt = `${buildAnalyzePrompt({
        candidate: { name: functionName, file, why },
        root,
        analysisFile,
        systemContext:
          typeof params["systemContext"] === "string" ? params["systemContext"] : "{}",
      })}

After writing ${analysisFile}, call the \`submit_record\` tool with the compact RECORD_SCHEMA JSON.`;

      const analyzeThinking = await resolveAnalyzeThinking(ctx);
      const res = await runPiChild({
        phase: "analyze",
        label: functionName,
        prompt: analyzePrompt,
        systemPrompt,
        thinkingLevel: analyzeThinking,
        tools: ["read", "write", "edit", "grep", "find", "ls"],
        cwd,
        stateDir,
        ctx,
        signal,
        timeoutMs: clampChildTimeout(ANALYZE_TIMEOUT_MS, "analyze"),
      });

      if (!res.data || res.error) {
        return {
          content: [{ type: "text", text: res.error ?? "Function analysis failed" }],
          details: { ok: false, error: res.error },
          usage: res.usage,
          isError: true,
        };
      }

      await saveRecord(stateDir, res.data, { cwd, checkFile: true });
      return {
        content: [{ type: "text", text: JSON.stringify(res.data, null, 2) }],
        details: { ok: true, record: res.data },
        usage: res.usage,
        isError: false,
      };
    },
  });
}
