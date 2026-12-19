// OpenCode V2 server plugin for audit-context-building (ACC-1297, ready for ACC-1210).
// Matches OpenCode's Promise plugin contract (`Plugin.define` returns `{ id, setup }`,
// zero external npm dependencies).
// Registers:
//   - `function-analyzer` subagent via `ctx.agent.transform` (`mode: "subagent"`, shell denied)
//   - `audit_context` tool: native 3-phase Orient -> parallel isolated child sessions -> Synthesize
//   - `analyze_function` tool: single-function isolated child session
//   - Deterministic record/finalization tools (`audit_context_save_record`, `audit_context_finalize`)
import { mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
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
  ORIENTATION_SCHEMA,
  RECORD_SCHEMA,
  safeInsideCwd,
  saveOrientation,
  saveRecord,
  slug,
  SYNTHESIS_SCHEMA,
  validateOrientation,
  validateRecord,
  validateSynthesis,
} from "../skills/audit-context-building/scripts/audit-context-lib.mjs";

const DEFAULT_CONCURRENCY = 4;
const MAX_CONCURRENCY = 6;
const AGENT_ID = "function-analyzer";

function extractLastAssistantText(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg?.role !== "assistant" && msg?.info?.role !== "assistant") continue;
    const parts = msg.parts ?? msg.content;
    if (typeof parts === "string" && parts.trim() !== "") return parts;
    if (Array.isArray(parts)) {
      const texts = parts
        .filter((p) => p && (p.type === "text" || typeof p.text === "string"))
        .map((p) => p.text)
        .filter((t) => typeof t === "string" && t.trim() !== "");
      if (texts.length > 0) return texts.join("\n");
    }
  }
  return "";
}

async function runChildSession(ctx, { title, agent, prompt, validate, signal, maxAttempts = 2 }) {
  if (signal?.aborted) {
    return { data: null, error: "cancelled before start" };
  }
  const created = await ctx.session.create({ title });
  const sessionID = created.id ?? created.sessionID;
  const onAbort = () => {
    void ctx.session.interrupt?.({ sessionID, resume: false }).catch(() => undefined);
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    if (agent) {
      await ctx.session.switchAgent({ sessionID, agent });
    }
    let nextPrompt = prompt;
    let lastError = "child session returned no structured JSON";

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      if (signal?.aborted) return { data: null, error: "cancelled" };
      await ctx.session.prompt({ sessionID, text: nextPrompt });
      await ctx.session.wait({ sessionID });
      const messages = await ctx.session.context({ sessionID });
      const text = extractLastAssistantText(messages);
      const parsed = extractJsonObject(text);
      if (parsed === null) {
        lastError = "reply did not contain a valid JSON object matching the required schema";
      } else {
        const errors = await validate(parsed);
        if (errors.length === 0) {
          return { data: parsed, error: null };
        }
        lastError = errors.join("; ");
      }
      nextPrompt = `Your structured JSON response failed validation:\n- ${lastError}\n\nFix the file on disk if needed and reply with ONLY a valid JSON object matching the required schema.`;
    }
    return { data: null, error: lastError };
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}

async function mapConcurrent(items, concurrency, fn) {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  const out = new Array(items.length);
  let cursor = 0;
  await Promise.all(
    Array.from({ length: limit }, async () => {
      while (cursor < items.length) {
        const idx = cursor++;
        out[idx] = await fn(items[idx], idx);
      }
    }),
  );
  return out;
}

export default {
  id: "audit-context-building",
  async setup(ctx) {
    const analyzerSystemPrompt = await buildFunctionAnalyzerSystemPrompt();

    const agentReg = await ctx.agent.transform((editor) => {
      editor.update(AGENT_ID, (agent) => {
        agent.description =
          "Analyzes one function in depth for audit context: invariants, assumptions, and what its callees establish. Writes prose to disk and returns only a compact JSON record.";
        agent.mode = "subagent";
        agent.system = analyzerSystemPrompt;
        agent.permissions = [
          ...(Array.isArray(agent.permissions) ? agent.permissions : []),
          { action: "shell", resource: "*", effect: "deny" },
          { action: "subagent", resource: "*", effect: "deny" },
        ];
      });
    });

    const toolReg = await ctx.tool.transform((editor) => {
      editor.add({
        name: "audit_context",
        description:
          "Run the full 3-phase audit-context-building workflow in isolated OpenCode child sessions: Orient -> parallel function-analyzer sessions -> Synthesize DOSSIER.md.",
        input: {
          type: "object",
          properties: {
            path: { type: "string", description: 'Target path (default: ".")' },
            focus: { type: "string", description: "Optional subsystem/module focus" },
            outDir: {
              type: "string",
              description: 'Output directory (default: "audit-context")',
            },
            findingsOut: {
              type: "string",
              description: 'Optional deterministic findings.md path (e.g. "security-review/findings.md")',
            },
            limit: { type: "integer", minimum: 1, maximum: MAX_LIMIT },
            concurrency: { type: "integer", minimum: 1, maximum: MAX_CONCURRENCY },
          },
          additionalProperties: false,
        },
        execute: async (input, toolCtx) => {
          const cwd = ctx.location?.directory ?? process.cwd();
          const root = input?.path?.trim() || ".";
          const focus = input?.focus?.trim() || null;
          const outDir = input?.outDir?.trim() || "audit-context";
          const findingsOut = input?.findingsOut?.trim() || null;
          const limit = Math.max(1, Math.min(input?.limit ?? DEFAULT_LIMIT, MAX_LIMIT));
          const concurrency = Math.max(
            1,
            Math.min(input?.concurrency ?? DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
          );

          const absOut = safeInsideCwd(cwd, outDir, "outDir");
          if (findingsOut) safeInsideCwd(cwd, findingsOut, "findingsOut");
          await mkdir(join(absOut, "functions"), { recursive: true });
          const stateDir = await defaultStateDir(cwd, outDir);
          await mkdir(stateDir, { recursive: true });

          await toolCtx?.progress?.({ status: `Orienting ${root}` });
          const orientPrompt = `${buildOrientPrompt({ root, focus, maxCandidates: MAX_LIMIT })}

Reply with ONLY a JSON object matching this JSON Schema:
${JSON.stringify(ORIENTATION_SCHEMA)}`;

          const orientRes = await runChildSession(ctx, {
            title: `audit-context orient: ${focus ?? root}`,
            agent: "explore",
            prompt: orientPrompt,
            validate: (data) => validateOrientation(data),
            signal: toolCtx?.signal,
          });
          if (!orientRes.data) {
            return {
              content: JSON.stringify({ error: orientRes.error, root }, null, 2),
            };
          }

          const orientation = orientRes.data;
          await saveOrientation(stateDir, orientation);
          const selected = orientation.candidates.slice(0, limit);
          const dropped = orientation.candidates.slice(limit);

          const systemContext = {
            language: orientation.language,
            actors: orientation.actors,
            entrypoints: orientation.entrypoints,
            state: orientation.state,
          };

          const failures = [];
          const skippedForDeadline = [];
          let deadlineWrapReason = null;
          let done = 0;
          await mapConcurrent(selected, concurrency, async (candidate, index) => {
            if (toolCtx?.signal?.aborted) return;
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

After writing ${analysisFile}, reply with ONLY a JSON object matching this JSON Schema:
${JSON.stringify(RECORD_SCHEMA)}`;
            const res = await runChildSession(ctx, {
              title: `audit-context analyze: ${candidate.name}`,
              agent: AGENT_ID,
              prompt: analyzePrompt,
              validate: (data) => validateRecord(data, { cwd, checkFile: true }),
              signal: toolCtx?.signal,
            });
            done++;
            if (res.data) {
              await saveRecord(stateDir, res.data, { cwd, checkFile: true });
            } else {
              failures.push({
                function: candidate.name,
                file: candidate.file,
                error: res.error,
              });
            }
            await toolCtx?.progress?.({
              status: `Analyzed ${done}/${selected.length} (${failures.length} failed${skippedForDeadline.length ? `, ${skippedForDeadline.length} skipped for deadline` : ""})`,
            });
          });

          const packet = await buildSynthesisPacket(stateDir);
          if (packet.analyzedCount === 0) {
            return {
              content: JSON.stringify(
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
            };
          }

          await toolCtx?.progress?.({ status: `Synthesizing ${outDir}/DOSSIER.md` });
          const synthPrompt = `${buildSynthesizePrompt({ root, outDir, packet, skippedForDeadline })}

After writing ${outDir}/DOSSIER.md, reply with ONLY a JSON object matching this JSON Schema:
${JSON.stringify(SYNTHESIS_SCHEMA)}`;
          const synthRes = await runChildSession(ctx, {
            title: `audit-context synthesize: ${focus ?? root}`,
            agent: "build",
            prompt: synthPrompt,
            validate: (data) => validateSynthesis(data, { cwd, checkFile: true }),
            signal: toolCtx?.signal,
          });

          const finalized = await finalizeAuditOutputs(cwd, outDir, stateDir, {
            maxFiles: DEFAULT_MAX_FUNCTION_FILES,
            maxBytes: DEFAULT_MAX_FILE_BYTES,
            findingsOut,
          });

          const synthesis = synthRes.data ?? {};
          return {
            content: JSON.stringify(
              {
                root,
                focus,
                dossier: synthesis.dossierFile ?? `${outDir}/DOSSIER.md`,
                dossierFiles: finalized.dossierFiles,
                synthesisError: synthRes.error ?? null,
                findingsWritten: finalized.findingsWritten,
                findingsFiles: finalized.findingsFiles,
                functionsMerged: finalized.functions.merged,
                functionFileCount: finalized.functions.afterCount,
                deadlineWrapReason,
                skippedForDeadline,
                analyzed: finalized.packet.records.map((r) => ({
                  function: r.function,
                  file: r.file,
                  analysis: r.analysisFile,
                })),
                failedAnalyses: failures,
                notAnalyzed: dropped.map((c) => `${c.name} (${c.file})`),
                trustBoundaries: synthesis.trustBoundaries ?? [],
                fragilityClusters: synthesis.fragilityClusters ?? [],
                unenforcedAssumptions: finalized.packet.unenforcedAssumptions,
                openQuestions: finalized.packet.openQuestions,
                unresolved: synthesis.unresolved ?? [],
              },
              null,
              2,
            ),
          };
        },
      });

      editor.add({
        name: "analyze_function",
        description:
          "Dispatch an isolated function-analyzer child session on one function, writing prose to disk and returning only the compact RECORD_SCHEMA JSON.",
        input: {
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
          additionalProperties: false,
        },
        execute: async (input, toolCtx) => {
          const cwd = ctx.location?.directory ?? process.cwd();
          const root = input.root?.trim() || ".";
          const outDir = input.outDir?.trim() || "audit-context";
          const analysisFile =
            input.analysisFile?.trim() ||
            `${outDir}/functions/${slug(input.functionName)}.md`;
          safeInsideCwd(cwd, analysisFile, "analysisFile");
          await mkdir(dirname(resolve(cwd, analysisFile)), { recursive: true });
          const stateDir = await defaultStateDir(cwd, outDir);
          await mkdir(stateDir, { recursive: true });

          const prompt = `${buildAnalyzePrompt({
            candidate: {
              name: input.functionName,
              file: input.file,
              why: input.why?.trim() || "requested directly",
            },
            root,
            analysisFile,
            systemContext: input.systemContext ?? "{}",
          })}

After writing ${analysisFile}, reply with ONLY a JSON object matching this JSON Schema:
${JSON.stringify(RECORD_SCHEMA)}`;

          const res = await runChildSession(ctx, {
            title: `audit-context analyze: ${input.functionName}`,
            agent: AGENT_ID,
            prompt,
            validate: (data) => validateRecord(data, { cwd, checkFile: true }),
            signal: toolCtx?.signal,
          });
          if (!res.data) {
            return { content: JSON.stringify({ ok: false, error: res.error }, null, 2) };
          }
          await saveRecord(stateDir, res.data, { cwd, checkFile: true });
          return { content: JSON.stringify(res.data, null, 2) };
        },
      });
    });

    return async () => {
      await toolReg?.dispose?.();
      await agentReg?.dispose?.();
    };
  },
};
