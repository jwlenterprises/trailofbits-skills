import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  buildSynthesisPacket,
  defaultStateDir,
  finalizeAuditOutputs,
  getDeadlineState,
  mergeFunctionFiles,
  renderFindingsMarkdown,
  saveOrientation,
  saveRecord,
  stepDownEffort,
  validateOrientation,
  validateRecord,
  writeChunkedMarkdown,
} from "../skills/audit-context-building/scripts/audit-context-lib.mjs";
import opencodePlugin from "../opencode/index.mjs";
import piExtension from "../pi/audit-context.ts";
import piChildExtension from "../pi/child-structured-output.ts";

const execFileAsync = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(HERE, "..");
const HELPER = join(
  PLUGIN_ROOT,
  "skills",
  "audit-context-building",
  "scripts",
  "audit-context-helper.mjs",
);
const MCP_SERVER = join(
  PLUGIN_ROOT,
  "skills",
  "audit-context-building",
  "scripts",
  "audit-context-mcp.mjs",
);

const SAMPLE_ORIENTATION = {
  language: "TypeScript",
  modules: [{ name: "auth", path: "src/auth.ts", role: "token verification" }],
  entrypoints: [
    { name: "verifyToken", file: "src/auth.ts", reachableBy: "untrusted HTTP client" },
  ],
  actors: [{ name: "anonymous", trust: "untrusted" }],
  state: [{ name: "sessions", file: "src/store.ts", writtenBy: ["createSession"] }],
  candidates: [
    { name: "verifyToken", file: "src/auth.ts", why: "validates untrusted bearer token" },
    { name: "parseHeader", file: "src/auth.ts", why: "splits authorization header" },
  ],
};

function makeProse(fnName, file, lines = "L10-L42") {
  return `## \`${fnName}\` in ${file} (${lines})

**Purpose:** Parses and validates incoming authentication credentials before session lookup.

**Inputs & Assumptions:**
- \`raw\` (string): bearer token header. Trust: untrusted.
- Preconditions: caller assumes \`raw\` was trimmed; established by nothing found.

**Outputs & Effects:**
- Returns verified principal or throws on invalid signature at L38.

**Block-by-Block:**
- L12-L24: extracts header prefix and decodes payload.
- L26-L40: verifies signature against key store.

**Cross-Function Dependencies:**
- Callee \`decodePayload\` (internal): assumes non-empty string on all paths.

**Open Questions:**
- unclear; need to inspect key rotation cache in src/keys.ts
`;
}

function makeRecord(fnName, file, analysisFile, lines = "L10-L42") {
  return {
    function: fnName,
    file,
    lines,
    analysisFile,
    invariants: [{ claim: "Signature checked before returning principal", evidence: "L34-L38" }],
    assumptions: [
      { claim: "Header length is bounded before parsing", establishedBy: "nothing found" },
      { claim: "Key store is initialized", establishedBy: "initApp L14" },
    ],
    calls: [
      {
        callee: "decodePayload",
        kind: "internal",
        propagates: "Assumes base64url input without whitespace",
      },
    ],
    callers: ["handleRequest"],
    sharedState: ["sessions"],
    openQuestions: ["unclear; need to inspect key rotation cache in src/keys.ts"],
  };
}

let workDir;

beforeEach(async () => {
  workDir = await mkdtemp(join(tmpdir(), "audit-ctx-test-"));
});

afterEach(async () => {
  await rm(workDir, { recursive: true, force: true });
});

describe("audit-context-lib", () => {
  it("validates orientation, rejects placeholders and missing files, and aggregates deterministically", async () => {
    assert.deepEqual(validateOrientation(SAMPLE_ORIENTATION), []);
    assert.ok(validateOrientation({ modules: [] }).length > 0);

    const analysisPath = "audit-context/functions/01-verifyToken.md";
    await mkdir(join(workDir, "audit-context", "functions"), { recursive: true });
    await writeFile(join(workDir, analysisPath), makeProse("verifyToken", "src/auth.ts"));

    const goodRecord = makeRecord("verifyToken", "src/auth.ts", analysisPath);
    assert.deepEqual(await validateRecord(goodRecord, { cwd: workDir }), []);

    // Reject "Not assessed" shortcut
    const badRecord = {
      ...goodRecord,
      assumptions: [{ claim: "bounds checked", establishedBy: "Not assessed" }],
    };
    const badErrors = await validateRecord(badRecord, { cwd: workDir });
    assert.ok(badErrors.some((e) => e.includes("Not assessed")));

    // Reject whole-field / explicit placeholder shortcuts ("TBD", "[TODO]")
    const tbdErrors = await validateRecord(
      { ...goodRecord, assumptions: [{ claim: "bounds checked", establishedBy: "TBD" }] },
      { cwd: workDir },
    );
    assert.ok(tbdErrors.some((e) => e.includes("placeholder text")));
    const todoMarkerErrors = await validateRecord(
      { ...goodRecord, invariants: [{ claim: "[TODO] fill later", evidence: "L10" }] },
      { cwd: workDir },
    );
    assert.ok(todoMarkerErrors.some((e) => e.includes("placeholder text")));

    // Accept legitimate security prose mentioning "skipped" or "placeholder" (ACC-1306)
    const proseWithSkippedPath = "audit-context/functions/02-checkAuth.md";
    await writeFile(
      join(workDir, proseWithSkippedPath),
      `# checkAuth\n\n## Context\nWhen the preview header is set, signature verification is skipped (L18-L29) and a placeholder bearer token is forwarded to the proxy (L34).\n\n## Assumptions\n- Auth check is skipped when running in preview mode (L18-L29).\n`,
    );
    const proseWithSkippedRecord = {
      ...goodRecord,
      function: "checkAuth",
      analysisFile: proseWithSkippedPath,
      invariants: [
        {
          claim: "Rejects requests when signature check is not skipped",
          evidence: "L22-L29 returns 401 before forwarding placeholder credentials",
        },
      ],
      assumptions: [
        {
          claim: "Upstream proxy strips the placeholder bearer token before forwarding",
          establishedBy: "nothing found",
        },
      ],
    };
    assert.deepEqual(await validateRecord(proseWithSkippedRecord, { cwd: workDir }), []);

    // Reject missing prose file
    const missingFileErrors = await validateRecord(
      { ...goodRecord, analysisFile: "audit-context/functions/missing.md" },
      { cwd: workDir },
    );
    assert.ok(missingFileErrors.some((e) => e.includes("could not be read")));

    // Reject traversal outside cwd
    const escapeErrors = await validateRecord(
      { ...goodRecord, analysisFile: "../outside.md" },
      { cwd: workDir },
    );
    assert.ok(escapeErrors.some((e) => e.includes("must stay inside")));

    // Save state & build synthesis packet
    await mkdir(join(workDir, ".accrued-work"), { recursive: true });
    const stateDir = await defaultStateDir(workDir, "audit-context");
    assert.ok(stateDir.includes(".accrued-work"));

    await saveOrientation(stateDir, SAMPLE_ORIENTATION);
    const saved = await saveRecord(stateDir, goodRecord, { cwd: workDir });
    assert.equal(saved.unestablishedCount, 1);
    assert.equal(saved.openQuestionsCount, 1);

    const packet = await buildSynthesisPacket(stateDir);
    assert.equal(packet.analyzedCount, 1);
    assert.equal(packet.notAnalyzed.length, 1);
    assert.equal(packet.notAnalyzed[0].name, "parseHeader");
    assert.equal(packet.unenforcedAssumptions.length, 1);
    assert.equal(packet.openQuestions.length, 1);

    const md = renderFindingsMarkdown(packet);
    assert.match(md, /U-001/);
    assert.match(md, /Q-001/);
    assert.match(md, /nothing found/);
  });

  it("merges function files into one file per source file when exceeding maxFiles", async () => {
    const fnDir = join(workDir, "audit-context", "functions");
    await mkdir(fnDir, { recursive: true });
    for (let i = 1; i <= 5; i++) {
      const src = i <= 3 ? "src/alpha.ts" : "src/beta.ts";
      await writeFile(
        join(fnDir, `${String(i).padStart(2, "0")}-fn${i}.md`),
        makeProse(`fn${i}`, src, `L${i * 10}-L${i * 10 + 5}`),
      );
    }

    const res = await mergeFunctionFiles(workDir, "audit-context", { maxFiles: 3 });
    assert.equal(res.merged, true);
    assert.equal(res.beforeCount, 5);
    assert.equal(res.afterCount, 2);

    const remaining = (await readdir(fnDir)).sort();
    assert.equal(remaining.length, 2);
    const alphaContent = await readFile(join(fnDir, remaining[0]), "utf8");
    assert.match(alphaContent, /fn1/);
    assert.match(alphaContent, /fn2/);
    assert.match(alphaContent, /fn3/);
  });

  it("steps down subagent reasoning effort across model ladders and computes deadline wrap-up", () => {
    // Kimi / Ergo ladder
    const kimi = ["off", "low", "medium", "high", "xhigh", "max"];
    assert.equal(stepDownEffort("max", kimi), "high");
    assert.equal(stepDownEffort("xhigh", kimi), "high");
    assert.equal(stepDownEffort("high", kimi), "medium");
    assert.equal(stepDownEffort("medium", kimi), "low");
    assert.equal(stepDownEffort("low", kimi), "low");
    assert.equal(stepDownEffort("off", kimi), "off");
    assert.equal(stepDownEffort("none", kimi), "off");

    // GLM 5.4 ladder (no medium)
    const glm54 = ["low", "high", "max"];
    assert.equal(stepDownEffort("max", glm54), "high");
    assert.equal(stepDownEffort("high", glm54), "low");

    // Gemma / Nova / gpt-oss ladder
    const three = ["low", "medium", "high"];
    assert.equal(stepDownEffort("high", three), "medium");

    // No efforts (MiniMax / Devstral)
    assert.equal(stepDownEffort(undefined, []), undefined);

    // Without env deadline
    const noDl = getDeadlineState({ deadlineMs: null, now: 1_000_000 });
    assert.equal(noDl.hasDeadline, false);
    assert.equal(noDl.shouldWrapUp, false);

    // 6h run with 2h left -> keep going
    const plenty = getDeadlineState({
      now: 1_000_000,
      deadlineMs: 1_000_000 + 120 * 60_000,
      timeoutMs: 360 * 60_000,
    });
    assert.equal(plenty.hasDeadline, true);
    assert.equal(plenty.shouldWrapUp, false);

    // 6h run with 30m left (< 45m reserve) -> wrap up
    const wrap = getDeadlineState({
      now: 1_000_000,
      deadlineMs: 1_000_000 + 30 * 60_000,
      timeoutMs: 360 * 60_000,
    });
    assert.equal(wrap.shouldWrapUp, true);
    assert.match(wrap.reason, /wrap-up reserve/);

    // Short 20m run -> 25% reserve = 5m (not 45m)
    const shortOk = getDeadlineState({
      now: 1_000_000,
      deadlineMs: 1_000_000 + 10 * 60_000,
      timeoutMs: 20 * 60_000,
    });
    assert.equal(shortOk.shouldWrapUp, false);
    const shortWrap = getDeadlineState({
      now: 1_000_000,
      deadlineMs: 1_000_000 + 4 * 60_000,
      timeoutMs: 20 * 60_000,
    });
    assert.equal(shortWrap.shouldWrapUp, true);
  });

  it("splits oversized Markdown files cleanly and removes stale parts on rewrite", async () => {
    const outFile = join(workDir, "security-review", "findings.md");
    const big =
      "# Audit Context Findings\n\n" +
      Array.from({ length: 40 }, (_, i) => `- **U-${String(i + 1).padStart(3, "0")}** ` + "x".repeat(120)).join("\n\n");
    const parts = await writeChunkedMarkdown(outFile, big, { maxBytes: 1500 });
    assert.ok(parts.length >= 3, `expected >=3 chunks, got ${parts.length}`);
    for (const p of parts) {
      const text = await readFile(p, "utf8");
      assert.ok(Buffer.byteLength(text, "utf8") <= 1500);
    }
    const part2 = await readFile(join(workDir, "security-review", "findings-part-2.md"), "utf8");
    assert.match(part2, /\(Part 2\)/);

    // Rewriting smaller content removes stale -part-N.md siblings
    const smallParts = await writeChunkedMarkdown(outFile, "# Audit Context Findings\n\nSmall.\n", {
      maxBytes: 1500,
    });
    assert.equal(smallParts.length, 1);
    const remaining = await readdir(join(workDir, "security-review"));
    assert.deepEqual(remaining, ["findings.md"]);

    // finalizeAuditOutputs splits DOSSIER.md + findings.md when over maxBytes
    await mkdir(join(workDir, "audit-context", "functions"), { recursive: true });
    const fnPath = "audit-context/functions/01-verifyToken.md";
    await writeFile(join(workDir, fnPath), makeProse("verifyToken", "src/auth.ts"));
    await writeFile(
      join(workDir, "audit-context", "DOSSIER.md"),
      "# Dossier\n\n" + Array.from({ length: 30 }, (_, i) => `Section ${i}: ` + "y".repeat(120)).join("\n\n"),
    );
    const stateDir = await defaultStateDir(workDir, "audit-context");
    await saveRecord(stateDir, makeRecord("verifyToken", "src/auth.ts", fnPath), { cwd: workDir });
    const fin = await finalizeAuditOutputs(workDir, "audit-context", stateDir, {
      maxBytes: 1500,
      findingsOut: "security-review/findings.md",
    });
    assert.ok(fin.dossierFiles.length >= 2);
    assert.equal(fin.findingsFiles.length, 1);
  });
});

describe("audit-context-helper CLI and MCP server", () => {
  it("runs save-orientation, save-record, synthesis-packet, and finalize via CLI", async () => {
    await mkdir(join(workDir, "security-review", "audit-context", "functions"), {
      recursive: true,
    });
    const analysisFile = "security-review/audit-context/functions/01-verifyToken.md";
    await writeFile(join(workDir, analysisFile), makeProse("verifyToken", "src/auth.ts"));

    const orientFile = join(workDir, "orient.json");
    const recFile = join(workDir, "record.json");
    await writeFile(orientFile, JSON.stringify(SAMPLE_ORIENTATION));
    await writeFile(
      recFile,
      JSON.stringify(makeRecord("verifyToken", "src/auth.ts", analysisFile)),
    );

    const out1 = await execFileAsync(process.execPath, [
      HELPER,
      "save-orientation",
      "--cwd",
      workDir,
      "--out-dir",
      "security-review/audit-context",
      "--input",
      orientFile,
    ]);
    assert.equal(JSON.parse(out1.stdout).ok, true);

    const out2 = await execFileAsync(process.execPath, [
      HELPER,
      "save-record",
      "--cwd",
      workDir,
      "--out-dir",
      "security-review/audit-context",
      "--input",
      recFile,
    ]);
    assert.equal(JSON.parse(out2.stdout).unestablishedCount, 1);

    const out3 = await execFileAsync(process.execPath, [
      HELPER,
      "finalize",
      "--cwd",
      workDir,
      "--out-dir",
      "security-review/audit-context",
      "--findings-out",
      "security-review/findings.md",
    ]);
    const finalRes = JSON.parse(out3.stdout);
    assert.equal(finalRes.ok, true);
    assert.equal(finalRes.unenforcedAssumptions, 1);
    const findingsText = await readFile(join(workDir, "security-review/findings.md"), "utf8");
    assert.match(findingsText, /verifyToken/);
  });

  it("serves MCP tools over stdio JSON-RPC 2.0", async () => {
    await mkdir(join(workDir, "audit-context", "functions"), { recursive: true });
    const analysisFile = "audit-context/functions/01-verifyToken.md";
    await writeFile(join(workDir, analysisFile), makeProse("verifyToken", "src/auth.ts"));

    const child = spawn(process.execPath, [MCP_SERVER], {
      cwd: workDir,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const responses = [];
    let buf = "";
    child.stdout.on("data", (c) => {
      buf += c.toString("utf8");
      let nl = buf.indexOf("\n");
      while (nl !== -1) {
        responses.push(JSON.parse(buf.slice(0, nl)));
        buf = buf.slice(nl + 1);
        nl = buf.indexOf("\n");
      }
    });

    const rpc = (id, method, params = {}) => {
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    };

    rpc(1, "initialize", { protocolVersion: "2024-11-05" });
    rpc(2, "tools/list");
    rpc(3, "tools/call", {
      name: "audit_context_save_orientation",
      arguments: { orientation: SAMPLE_ORIENTATION },
    });
    rpc(4, "tools/call", {
      name: "audit_context_save_record",
      arguments: {
        record: makeRecord("verifyToken", "src/auth.ts", analysisFile),
      },
    });
    rpc(5, "tools/call", {
      name: "audit_context_synthesis_packet",
      arguments: {},
    });
    child.stdin.end();
    await new Promise((resolveExit) => child.once("close", resolveExit));

    assert.equal(responses.length, 5);
    assert.equal(responses[0].result.serverInfo.name, "audit-context");
    assert.equal(responses[1].result.tools.length, 5);
    assert.equal(responses[2].result.isError, false);
    assert.equal(responses[3].result.isError, false);
    const packet = JSON.parse(responses[4].result.content[0].text);
    assert.equal(packet.analyzedCount, 1);
    assert.equal(packet.unenforcedAssumptions.length, 1);
  });
});

describe("Pi extensions (audit-context.ts & child-structured-output.ts)", () => {
  it("validates child-structured-output submit_record and terminates only when valid", async () => {
    const outFile = join(workDir, "child-out.json");
    const analysisFile = "audit-context/functions/01-verifyToken.md";
    await mkdir(join(workDir, "audit-context", "functions"), { recursive: true });
    await writeFile(join(workDir, analysisFile), makeProse("verifyToken", "src/auth.ts"));

    const prevPhase = process.env.AUDIT_CONTEXT_PHASE;
    const prevOut = process.env.AUDIT_CONTEXT_OUT_FILE;
    const prevCwd = process.env.AUDIT_CONTEXT_CWD;
    process.env.AUDIT_CONTEXT_PHASE = "analyze";
    process.env.AUDIT_CONTEXT_OUT_FILE = outFile;
    process.env.AUDIT_CONTEXT_CWD = workDir;

    try {
      const tools = [];
      piChildExtension({ registerTool: (t) => tools.push(t) });
      assert.equal(tools.length, 1);
      assert.equal(tools[0].name, "submit_record");

      // Invalid record returns isError and does not terminate
      const bad = await tools[0].execute(
        "c1",
        { ...makeRecord("verifyToken", "src/auth.ts", "missing.md") },
        undefined,
        undefined,
        { cwd: workDir },
      );
      assert.equal(bad.isError, true);
      assert.equal(bad.terminate, undefined);

      // Valid record writes output file and terminates
      const good = await tools[0].execute(
        "c2",
        makeRecord("verifyToken", "src/auth.ts", analysisFile),
        undefined,
        undefined,
        { cwd: workDir },
      );
      assert.equal(good.terminate, true);
      const written = JSON.parse(await readFile(outFile, "utf8"));
      assert.equal(written.function, "verifyToken");
    } finally {
      if (prevPhase === undefined) delete process.env.AUDIT_CONTEXT_PHASE;
      else process.env.AUDIT_CONTEXT_PHASE = prevPhase;
      if (prevOut === undefined) delete process.env.AUDIT_CONTEXT_OUT_FILE;
      else process.env.AUDIT_CONTEXT_OUT_FILE = prevOut;
      if (prevCwd === undefined) delete process.env.AUDIT_CONTEXT_CWD;
      else process.env.AUDIT_CONTEXT_CWD = prevCwd;
    }
  });

  it("orchestrates Orient -> Analyze -> Synthesize via fake Pi CLI, forwarding flags and rolling up usage", async () => {
    const fakePi = join(workDir, "fake-pi.mjs");
    const fakeAccruedExt = join(workDir, "fake-accrued-ext.js");
    const sessionDir = join(workDir, "pi-sessions");
    const invokedLog = join(workDir, "invocations.jsonl");
    await writeFile(fakeAccruedExt, "export default function() {}\n");

    await writeFile(
      fakePi,
      `#!/usr/bin/env node
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const phase = process.env.AUDIT_CONTEXT_PHASE;
const outFile = process.env.AUDIT_CONTEXT_OUT_FILE;
const cwd = process.env.AUDIT_CONTEXT_CWD;
const args = process.argv.slice(2);
const stdinPrompt = readFileSync(0, "utf8");
appendFileSync(${JSON.stringify(invokedLog)}, JSON.stringify({ phase, args, stdinBytes: Buffer.byteLength(stdinPrompt, "utf8") }) + "\\n");

// Persist a fake subagent session file when --session-dir is passed (without --session-id)
const sIdx = args.indexOf("--session-dir");
if (sIdx !== -1) {
  mkdirSync(args[sIdx + 1], { recursive: true });
  writeFileSync(join(args[sIdx + 1], phase + "-" + Math.random().toString(36).slice(2) + ".jsonl"), '{"type":"session"}\\n');
}

if (phase === "orient") {
  writeFileSync(outFile, JSON.stringify(${JSON.stringify(SAMPLE_ORIENTATION)}));
} else if (phase === "analyze") {
  const prompt = stdinPrompt;
  const fnMatch = prompt.match(/Analyze (\\S+) in (\\S+)/);
  const pathMatch = prompt.match(/Write the full prose analysis to (\\S+)\\./);
  const fnName = fnMatch[1];
  const srcFile = fnMatch[2];
  const analysisFile = pathMatch[1];
  const abs = join(cwd, analysisFile);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, ${JSON.stringify(makeProse("PLACEHOLDER", "src/auth.ts"))}.replace("PLACEHOLDER", fnName));
  writeFileSync(outFile, JSON.stringify({
    function: fnName,
    file: srcFile,
    lines: "L10-L42",
    analysisFile,
    invariants: [{ claim: "checked", evidence: "L12" }],
    assumptions: [{ claim: fnName + " assumes bounded input", establishedBy: "nothing found" }],
    calls: [],
    openQuestions: ["unclear; need to inspect caller of " + fnName]
  }));
} else if (phase === "synthesize") {
  const dossierPath = join(cwd, "security-review/audit-context/DOSSIER.md");
  mkdirSync(dirname(dossierPath), { recursive: true });
  writeFileSync(dossierPath, "# Dossier\\n\\n" + "System model synthesis with full cross-function invariants and boundaries.\\n".repeat(4));
  writeFileSync(outFile, JSON.stringify({
    dossierFile: "security-review/audit-context/DOSSIER.md",
    trustBoundaries: [{ actor: "anonymous", entrypoint: "verifyToken", reaches: "sessions" }],
    fragilityClusters: [{ area: "auth", why: "unbounded header parsing" }],
    unresolved: ["key rotation"]
  }));
}

process.stdout.write(JSON.stringify({
  type: "message_end",
  message: {
    role: "assistant",
    content: [{ type: "text", text: "done" }],
    usage: { input: 100, output: 40, reasoning: 15, cacheRead: 20, cacheWrite: 10, totalTokens: 170, cost: { input: 0.01, output: 0.02, cacheRead: 0, cacheWrite: 0, total: 0.03 } }
  }
}) + "\\n");
`,
    );
    await chmod(fakePi, 0o755);

    const prevCli = process.env.ACCRUED_PI_CLI;
    const prevExt = process.env.ACCRUED_PI_EXTENSION;
    const prevEffort = process.env.ACCRUED_PI_EFFORT_FIELD;
    const prevAgentDir = process.env.ACCRUED_PI_AGENT_DIR;
    const agentDir = join(workDir, "agent-dir");
    await mkdir(agentDir, { recursive: true });
    await writeFile(
      join(agentDir, "models.json"),
      JSON.stringify({
        providers: {
          "amazon-bedrock": {
            models: [
              {
                id: "us.amazon.ergo-1.0",
                thinkingLevelMap: {
                  off: null,
                  minimal: null,
                  low: "low",
                  medium: "medium",
                  high: "high",
                  xhigh: "xhigh",
                  max: "max",
                },
              },
            ],
          },
        },
      }),
    );
    process.env.ACCRUED_PI_CLI = fakePi;
    process.env.ACCRUED_PI_EXTENSION = fakeAccruedExt;
    process.env.ACCRUED_PI_EFFORT_FIELD = "reasoning.effort";
    process.env.ACCRUED_PI_AGENT_DIR = agentDir;

    try {
      const tools = new Map();
      piExtension({ registerTool: (t) => tools.set(t.name, t) });
      assert.ok(tools.has("audit_context"));
      assert.ok(tools.has("analyze_function"));

      const result = await tools.get("audit_context").execute(
        "call-1",
        {
          path: ".",
          outDir: "security-review/audit-context",
          findingsOut: "security-review/findings.md",
          limit: 2,
          concurrency: 2,
        },
        undefined,
        undefined,
        {
          cwd: workDir,
          model: { provider: "amazon-bedrock", id: "us.amazon.ergo-1.0" },
          thinkingLevel: "max",
          sessionManager: { getSessionDir: () => sessionDir },
        },
      );

      assert.equal(result.isError, false);
      const summary = JSON.parse(result.content[0].text);
      assert.equal(summary.analyzed.length, 2);
      assert.equal(summary.unenforcedAssumptions.length, 2);
      assert.equal(summary.openQuestions.length, 2);
      assert.equal(summary.findingsWritten, "security-review/findings.md");
      assert.equal(summary.analyzeThinking, "high");

      // 4 children ran (1 orient + 2 analyze + 1 synthesize) => 4x usage
      assert.equal(result.usage.input, 400);
      assert.equal(result.usage.output, 160);
      assert.equal(result.usage.reasoning, 60);
      assert.equal(result.usage.cacheRead, 80);
      assert.equal(result.usage.cacheWrite, 40);

      // Subagent transcripts landed in <sessionDir>/subagents/
      const subTranscripts = await readdir(join(sessionDir, "subagents"));
      assert.equal(subTranscripts.length, 4);

      // Orient & synthesize stay at parent 'max'; analyze steps down one notch to 'high'
      const invs = (await readFile(invokedLog, "utf8"))
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      assert.equal(invs.length, 4);
      const expectedSubmitTool = {
        orient: "submit_orientation",
        analyze: "submit_record",
        synthesize: "submit_synthesis",
      };
      for (const inv of invs) {
        assert.ok(inv.args.includes(fakeAccruedExt));
        assert.ok(inv.args.includes("--effort-field=reasoning.effort"));
        assert.ok(inv.args.includes("amazon-bedrock/us.amazon.ergo-1.0"));
        assert.ok(inv.args.includes("--no-mcp"));
        assert.ok(!inv.args.includes("--"), "prompt must be delivered via stdin, not argv");
        assert.ok(inv.stdinBytes > 0, `phase ${inv.phase} must receive prompt on stdin`);
        assert.ok(!inv.args.includes("--session-id"), "should not pass --session-id for fresh subagent sessions");
        const toolsIdx = inv.args.indexOf("--tools");
        assert.ok(toolsIdx !== -1);
        const toolList = inv.args[toolsIdx + 1].split(",");
        assert.ok(
          toolList.includes(expectedSubmitTool[inv.phase]),
          `phase ${inv.phase} --tools (${toolList.join(",")}) must allow ${expectedSubmitTool[inv.phase]}`,
        );
        const tIdx = inv.args.indexOf("--thinking");
        assert.ok(tIdx !== -1);
        const expectedThinking = inv.phase === "analyze" ? "high" : "max";
        assert.equal(inv.args[tIdx + 1], expectedThinking);
      }

      const findings = await readFile(join(workDir, "security-review/findings.md"), "utf8");
      assert.match(findings, /U-001/);
      assert.match(findings, /U-002/);
    } finally {
      if (prevCli === undefined) delete process.env.ACCRUED_PI_CLI;
      else process.env.ACCRUED_PI_CLI = prevCli;
      if (prevExt === undefined) delete process.env.ACCRUED_PI_EXTENSION;
      else process.env.ACCRUED_PI_EXTENSION = prevExt;
      if (prevEffort === undefined) delete process.env.ACCRUED_PI_EFFORT_FIELD;
      else process.env.ACCRUED_PI_EFFORT_FIELD = prevEffort;
      if (prevAgentDir === undefined) delete process.env.ACCRUED_PI_AGENT_DIR;
      else process.env.ACCRUED_PI_AGENT_DIR = prevAgentDir;
    }
  });

  it("delivers >200 KiB synthesis prompts over stdin without overflowing argv (spawn E2BIG) (ACC-1306)", async () => {
    const fakePi = join(workDir, "fake-pi-large.mjs");
    const invokedLog = join(workDir, "invocations-large.jsonl");
    const largePayload = "x".repeat(120_000);

    await writeFile(
      fakePi,
      `#!/usr/bin/env node
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const phase = process.env.AUDIT_CONTEXT_PHASE;
const outFile = process.env.AUDIT_CONTEXT_OUT_FILE;
const cwd = process.env.AUDIT_CONTEXT_CWD;
const args = process.argv.slice(2);
const stdinPrompt = readFileSync(0, "utf8");
appendFileSync(${JSON.stringify(invokedLog)}, JSON.stringify({ phase, argsLen: args.join(" ").length, stdinBytes: Buffer.byteLength(stdinPrompt, "utf8") }) + "\\n");

if (phase === "orient") {
  writeFileSync(outFile, JSON.stringify(${JSON.stringify(SAMPLE_ORIENTATION)}));
} else if (phase === "analyze") {
  const fnMatch = stdinPrompt.match(/Analyze (\\S+) in (\\S+)/);
  const pathMatch = stdinPrompt.match(/Write the full prose analysis to (\\S+)\\./);
  const fnName = fnMatch[1];
  const srcFile = fnMatch[2];
  const analysisFile = pathMatch[1];
  const abs = join(cwd, analysisFile);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, ${JSON.stringify(makeProse("PLACEHOLDER", "src/auth.ts"))}.replace("PLACEHOLDER", fnName));
  writeFileSync(outFile, JSON.stringify({
    function: fnName,
    file: srcFile,
    lines: "L10-L42",
    analysisFile,
    invariants: [{ claim: "checked " + ${JSON.stringify(largePayload)}, evidence: "L12" }],
    assumptions: [{ claim: fnName + " assumes bounded input", establishedBy: "nothing found" }],
    calls: [],
    openQuestions: ["unclear; need to inspect caller of " + fnName]
  }));
} else if (phase === "synthesize") {
  const dossierPath = join(cwd, "security-review/audit-context/DOSSIER.md");
  mkdirSync(dirname(dossierPath), { recursive: true });
  writeFileSync(dossierPath, "# Dossier\\n\\n" + "System model synthesis with full cross-function invariants and boundaries.\\n".repeat(4));
  writeFileSync(outFile, JSON.stringify({
    dossierFile: "security-review/audit-context/DOSSIER.md",
    trustBoundaries: [],
    fragilityClusters: [],
    unresolved: []
  }));
}

process.stdout.write(JSON.stringify({
  type: "message_end",
  message: {
    role: "assistant",
    content: [{ type: "text", text: "done" }],
    usage: { input: 50, output: 20, reasoning: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 70 }
  }
}) + "\\n");
`,
    );
    await chmod(fakePi, 0o755);

    const prevCli = process.env.ACCRUED_PI_CLI;
    process.env.ACCRUED_PI_CLI = fakePi;
    try {
      const tools = new Map();
      piExtension({ registerTool: (t) => tools.set(t.name, t) });

      const result = await tools.get("audit_context").execute(
        "call-large",
        {
          path: ".",
          outDir: "security-review/audit-context",
          findingsOut: "security-review/findings.md",
          limit: 2,
          concurrency: 2,
        },
        undefined,
        undefined,
        {
          cwd: workDir,
          model: { provider: "amazon-bedrock", id: "us.amazon.ergo-1.0" },
          thinkingLevel: "max",
        },
      );

      assert.equal(result.isError, false);
      assert.equal(result.usage.input, 200);
      const invs = (await readFile(invokedLog, "utf8"))
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      const synth = invs.find((inv) => inv.phase === "synthesize");
      assert.ok(synth, "synthesize child should have executed");
      assert.ok(
        synth.stdinBytes > 200_000,
        `expected >200 KiB synthesis prompt over stdin, got ${synth.stdinBytes}`,
      );
      assert.ok(synth.argsLen < 2048, `argv must stay small, got ${synth.argsLen}`);
    } finally {
      if (prevCli === undefined) delete process.env.ACCRUED_PI_CLI;
      else process.env.ACCRUED_PI_CLI = prevCli;
    }
  });

  it("wraps up analyze phase early when ACCRUED_RUN_DEADLINE_MS enters reserve and still synthesizes", async () => {
    const fakePi = join(workDir, "fake-pi-dl.mjs");
    const countFile = join(workDir, "analyze-count.txt");
    await writeFile(countFile, "0");
    await writeFile(
      fakePi,
      `#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const phase = process.env.AUDIT_CONTEXT_PHASE;
const outFile = process.env.AUDIT_CONTEXT_OUT_FILE;
const cwd = process.env.AUDIT_CONTEXT_CWD;
const args = process.argv.slice(2);

if (phase === "orient") {
  writeFileSync(outFile, JSON.stringify(${JSON.stringify(SAMPLE_ORIENTATION)}));
} else if (phase === "analyze") {
  const n = Number(readFileSync(${JSON.stringify(countFile)}, "utf8")) + 1;
  writeFileSync(${JSON.stringify(countFile)}, String(n));
  const prompt = args[args.length - 1];
  const fnMatch = prompt.match(/Analyze (\\S+) in (\\S+)/);
  const pathMatch = prompt.match(/Write the full prose analysis to (\\S+)\\./);
  const abs = join(cwd, pathMatch[1]);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, ${JSON.stringify(makeProse("PLACEHOLDER", "src/auth.ts"))}.replace("PLACEHOLDER", fnMatch[1]));
  writeFileSync(outFile, JSON.stringify({
    function: fnMatch[1],
    file: fnMatch[2],
    lines: "L10-L42",
    analysisFile: pathMatch[1],
    invariants: [{ claim: "checked", evidence: "L12" }],
    assumptions: [{ claim: "bounded", establishedBy: "nothing found" }],
    calls: [],
    openQuestions: []
  }));
} else if (phase === "synthesize") {
  const dossierPath = join(cwd, "audit-context/DOSSIER.md");
  mkdirSync(dirname(dossierPath), { recursive: true });
  writeFileSync(dossierPath, "# Dossier\\n\\n" + "Wrapped up cleanly before deadline with analyzed functions.\\n".repeat(4));
  writeFileSync(outFile, JSON.stringify({
    dossierFile: "audit-context/DOSSIER.md",
    trustBoundaries: [],
    fragilityClusters: [],
    unresolved: []
  }));
}
process.stdout.write(JSON.stringify({ type: "message_end", message: { role: "assistant", content: [{ type: "text", text: "ok" }] } }) + "\\n");
`,
    );
    await chmod(fakePi, 0o755);

    // Pre-seed one analyzed record so synthesis can run even when deadline triggers before candidate #1
    const prevCli = process.env.ACCRUED_PI_CLI;
    const prevDl = process.env.ACCRUED_RUN_DEADLINE_MS;
    const prevTo = process.env.ACCRUED_RUN_TIMEOUT_MS;
    process.env.ACCRUED_PI_CLI = fakePi;
    process.env.ACCRUED_RUN_DEADLINE_MS = String(Date.now() + 10 * 60_000);
    process.env.ACCRUED_RUN_TIMEOUT_MS = String(360 * 60_000);

    try {
      await mkdir(join(workDir, "audit-context", "functions"), { recursive: true });
      const seededFile = "audit-context/functions/01-verifyToken.md";
      await writeFile(join(workDir, seededFile), makeProse("verifyToken", "src/auth.ts"));
      const stateDir = await defaultStateDir(workDir, "audit-context");
      await saveRecord(stateDir, makeRecord("verifyToken", "src/auth.ts", seededFile), { cwd: workDir });

      const tools = new Map();
      piExtension({ registerTool: (t) => tools.set(t.name, t) });
      const res = await tools.get("audit_context").execute(
        "call-dl",
        { path: ".", outDir: "audit-context", limit: 2, concurrency: 1 },
        undefined,
        undefined,
        { cwd: workDir, thinkingLevel: "high" },
      );
      assert.equal(res.isError, false);
      const summary = JSON.parse(res.content[0].text);
      assert.equal(summary.skippedForDeadline.length, 2);
      assert.match(summary.deadlineWrapReason, /wrap-up reserve/);
      assert.equal(Number(await readFile(countFile, "utf8")), 0);
      assert.equal(summary.dossier, "audit-context/DOSSIER.md");
    } finally {
      if (prevCli === undefined) delete process.env.ACCRUED_PI_CLI;
      else process.env.ACCRUED_PI_CLI = prevCli;
      if (prevDl === undefined) delete process.env.ACCRUED_RUN_DEADLINE_MS;
      else process.env.ACCRUED_RUN_DEADLINE_MS = prevDl;
      if (prevTo === undefined) delete process.env.ACCRUED_RUN_TIMEOUT_MS;
      else process.env.ACCRUED_RUN_TIMEOUT_MS = prevTo;
    }
  });
});

describe("OpenCode server plugin (opencode/index.mjs)", () => {
  it("registers function-analyzer agent and runs audit_context over child sessions", async () => {
    const agents = new Map();
    const tools = new Map();
    const sessions = new Map();
    let nextId = 1;

    const mockCtx = {
      location: { directory: workDir },
      agent: {
        async transform(cb) {
          cb({
            update(id, fn) {
              const a = agents.get(id) ?? { id, permissions: [] };
              fn(a);
              agents.set(id, a);
            },
          });
          return { async dispose() {} };
        },
      },
      tool: {
        async transform(cb) {
          cb({
            add(def) {
              tools.set(def.name, def);
            },
          });
          return { async dispose() {} };
        },
      },
      session: {
        async create({ title }) {
          const id = `sess-${nextId++}`;
          sessions.set(id, { id, title, agent: null, messages: [] });
          return { id };
        },
        async switchAgent({ sessionID, agent }) {
          sessions.get(sessionID).agent = agent;
        },
        async prompt({ sessionID, text }) {
          const s = sessions.get(sessionID);
          if (s.title.includes("orient")) {
            s.messages.push({
              role: "assistant",
              parts: [{ type: "text", text: JSON.stringify(SAMPLE_ORIENTATION) }],
            });
          } else if (s.title.includes("analyze")) {
            const fnMatch = text.match(/Analyze (\S+) in (\S+)/);
            const pathMatch = text.match(/Write the full prose analysis to (\S+)\./);
            const fnName = fnMatch[1];
            const srcFile = fnMatch[2];
            const analysisFile = pathMatch[1];
            await mkdir(dirname(join(workDir, analysisFile)), { recursive: true });
            await writeFile(join(workDir, analysisFile), makeProse(fnName, srcFile));
            s.messages.push({
              role: "assistant",
              parts: [
                {
                  type: "text",
                  text: JSON.stringify(makeRecord(fnName, srcFile, analysisFile)),
                },
              ],
            });
          } else if (s.title.includes("synthesize")) {
            await writeFile(
              join(workDir, "audit-context/DOSSIER.md"),
              "# Dossier\n\n" +
                "Comprehensive cross-function system model written by synthesis child session.\n".repeat(
                  4,
                ),
            );
            s.messages.push({
              role: "assistant",
              parts: [
                {
                  type: "text",
                  text: JSON.stringify({
                    dossierFile: "audit-context/DOSSIER.md",
                    trustBoundaries: [],
                    fragilityClusters: [],
                    unresolved: [],
                  }),
                },
              ],
            });
          }
        },
        async wait() {},
        async context({ sessionID }) {
          return sessions.get(sessionID).messages;
        },
      },
    };

    const cleanup = await opencodePlugin.setup(mockCtx);
    assert.equal(agents.get("function-analyzer").mode, "subagent");
    assert.ok(tools.has("audit_context"));
    assert.ok(tools.has("analyze_function"));

    const res = await tools.get("audit_context").execute({ path: ".", limit: 2 }, {});
    const parsed = JSON.parse(res.content);
    assert.equal(parsed.analyzed.length, 2);
    assert.equal(parsed.unenforcedAssumptions.length, 2);
    assert.equal(parsed.dossier, "audit-context/DOSSIER.md");
    await cleanup();
  });
});

describe("manifests and Codex agent TOML", () => {
  it("keeps Codex, Pi, and OpenCode manifests valid and pointing at existing files", async () => {
    const codexManifest = JSON.parse(
      await readFile(join(PLUGIN_ROOT, "codex/manifest.json"), "utf8"),
    );
    assert.deepEqual(codexManifest.agents, ["codex/agents/function-analyzer.toml"]);
    const agentToml = await readFile(
      join(PLUGIN_ROOT, codexManifest.agents[0]),
      "utf8",
    );
    assert.match(agentToml, /^name = "function_analyzer"$/m);
    assert.match(agentToml, /^description = "/m);
    assert.match(agentToml, /^model_reasoning_effort = "high"$/m);
    assert.match(agentToml, /^developer_instructions = """/m);

    const piManifest = JSON.parse(await readFile(join(PLUGIN_ROOT, "pi/manifest.json"), "utf8"));
    assert.deepEqual(piManifest.extensions, ["pi/audit-context.ts"]);

    const ocPkg = JSON.parse(await readFile(join(PLUGIN_ROOT, "opencode/package.json"), "utf8"));
    assert.equal(ocPkg.exports["."], "./index.mjs");
  });
});
