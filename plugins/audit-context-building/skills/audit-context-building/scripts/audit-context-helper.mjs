#!/usr/bin/env node
// CLI wrapper around audit-context-lib.mjs so Codex, Pi, OpenCode, or standalone runs can
// validate orientation/records, build compact synthesis packets, merge >190 function files,
// and render deterministic findings.md without pulling prose into the main context.
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import {
  buildSynthesisPacket,
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_FUNCTION_FILES,
  defaultStateDir,
  finalizeAuditOutputs,
  getDeadlineState,
  loadOrientation,
  loadRecords,
  safeInsideCwd,
  saveOrientation,
  saveRecord,
} from "./audit-context-lib.mjs";

async function readJsonInput(filePath) {
  if (filePath) {
    return JSON.parse(await readFile(filePath, "utf8"));
  }
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      cwd: { type: "string" },
      "out-dir": { type: "string", default: "audit-context" },
      "state-dir": { type: "string" },
      input: { type: "string" },
      "max-files": { type: "string" },
      "max-bytes": { type: "string" },
      "findings-out": { type: "string" },
      "skip-file-check": { type: "boolean", default: false },
    },
  });

  const cmd = positionals[0];
  const cwd = values.cwd ?? process.cwd();
  const outDir = values["out-dir"];
  const stateDir = values["state-dir"]
    ? safeInsideCwd(cwd, values["state-dir"], "state-dir")
    : await defaultStateDir(cwd, outDir);

  switch (cmd) {
    case "save-orientation": {
      const data = await readJsonInput(values.input);
      const res = await saveOrientation(stateDir, data);
      process.stdout.write(`${JSON.stringify({ ok: true, ...res }, null, 2)}\n`);
      return;
    }
    case "save-record": {
      const data = await readJsonInput(values.input);
      const res = await saveRecord(stateDir, data, {
        cwd,
        checkFile: !values["skip-file-check"],
      });
      process.stdout.write(`${JSON.stringify({ ok: true, ...res, deadline: getDeadlineState() }, null, 2)}\n`);
      return;
    }
    case "synthesis-packet": {
      const packet = await buildSynthesisPacket(stateDir);
      process.stdout.write(`${JSON.stringify({ ...packet, deadline: getDeadlineState() }, null, 2)}\n`);
      return;
    }
    case "finalize": {
      const maxFiles = values["max-files"]
        ? Number.parseInt(values["max-files"], 10)
        : DEFAULT_MAX_FUNCTION_FILES;
      const maxBytes = values["max-bytes"]
        ? Number.parseInt(values["max-bytes"], 10)
        : DEFAULT_MAX_FILE_BYTES;
      const finalized = await finalizeAuditOutputs(cwd, outDir, stateDir, {
        maxFiles,
        maxBytes,
        findingsOut: values["findings-out"] ?? null,
      });
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: true,
            analyzedCount: finalized.packet.analyzedCount,
            unenforcedAssumptions: finalized.packet.unenforcedAssumptions.length,
            openQuestions: finalized.packet.openQuestions.length,
            functions: finalized.functions,
            dossierFiles: finalized.dossierFiles,
            findingsWritten: finalized.findingsWritten,
            findingsFiles: finalized.findingsFiles,
          },
          null,
          2,
        )}\n`,
      );
      return;
    }
    case "status": {
      const orientation = await loadOrientation(stateDir);
      const records = await loadRecords(stateDir);
      process.stdout.write(
        `${JSON.stringify(
          {
            stateDir,
            oriented: orientation !== null,
            candidates: orientation?.candidates?.length ?? 0,
            analyzedCount: records.length,
            deadline: getDeadlineState(),
            functions: records.map((r) => ({
              function: r.function,
              file: r.file,
              analysisFile: r.analysisFile,
            })),
          },
          null,
          2,
        )}\n`,
      );
      return;
    }
    default:
      process.stderr.write(
        "usage: audit-context-helper.mjs <save-orientation|save-record|synthesis-packet|finalize|status> [--out-dir DIR] [--state-dir DIR] [--input FILE] [--max-files N] [--findings-out FILE]\n",
      );
      process.exit(2);
  }
}

main().catch((error) => {
  process.stderr.write(
    `${JSON.stringify({ ok: false, error: error instanceof Error ? error.message : String(error) })}\n`,
  );
  process.exit(1);
});
