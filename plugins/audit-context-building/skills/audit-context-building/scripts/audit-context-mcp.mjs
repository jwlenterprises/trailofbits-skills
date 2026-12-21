#!/usr/bin/env node
// Minimal stdio JSON-RPC 2.0 MCP server for audit-context-building (used by Codex and any
// MCP-capable harness). Enforces ORIENTATION_SCHEMA and RECORD_SCHEMA, verifies prose files
// exist on disk before accepting records, builds compact synthesis packets, merges >190
// function files into one file per source file, and renders deterministic findings.md.
// Zero external dependencies: Node 24 built-ins only.
import { createInterface } from "node:readline";
import {
  buildSynthesisPacket,
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_FUNCTION_FILES,
  defaultStateDir,
  finalizeAuditOutputs,
  getDeadlineState,
  loadOrientation,
  loadRecords,
  ORIENTATION_SCHEMA,
  RECORD_SCHEMA,
  safeInsideCwd,
  saveOrientation,
  saveRecord,
} from "./audit-context-lib.mjs";

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = { name: "audit-context", version: "2.0.6" };

const TOOLS = [
  {
    name: "audit_context_save_orientation",
    description:
      "Validate and persist Phase 1 orientation (modules, entrypoints, actors, state, ranked candidates). Call once per codebase or slice before analyzing functions.",
    inputSchema: {
      type: "object",
      required: ["orientation"],
      properties: {
        outDir: {
          type: "string",
          description: 'Output directory (default: "audit-context" or "security-review/audit-context")',
        },
        stateDir: {
          type: "string",
          description: "Optional state directory override inside the repository",
        },
        orientation: ORIENTATION_SCHEMA,
      },
    },
  },
  {
    name: "audit_context_save_record",
    description:
      "Validate a per-function RECORD_SCHEMA JSON record and verify its prose analysisFile exists on disk with line citations. Stores the compact record so prose never enters the orchestrator context.",
    inputSchema: {
      type: "object",
      required: ["record"],
      properties: {
        outDir: {
          type: "string",
          description: 'Output directory (default: "audit-context")',
        },
        stateDir: {
          type: "string",
          description: "Optional state directory override inside the repository",
        },
        record: RECORD_SCHEMA,
      },
    },
  },
  {
    name: "audit_context_synthesis_packet",
    description:
      "Return the compact Phase 3 synthesis packet: orientation, all saved compact function records, verbatim unenforced assumptions (nothing found), and all open questions.",
    inputSchema: {
      type: "object",
      properties: {
        outDir: { type: "string" },
        stateDir: { type: "string" },
      },
    },
  },
  {
    name: "audit_context_finalize",
    description:
      "Merge <outDir>/functions/*.md into one file per source file if more than maxFiles (default 190) exist, split any file exceeding maxBytes (default 1.8 MB), and optionally write deterministic chunked findings.md listing all unenforced assumptions and open questions.",
    inputSchema: {
      type: "object",
      properties: {
        outDir: { type: "string" },
        stateDir: { type: "string" },
        maxFiles: { type: "integer", minimum: 1 },
        maxBytes: { type: "integer", minimum: 1024 },
        findingsOut: {
          type: "string",
          description: 'Optional path to write findings Markdown (e.g. "security-review/findings.md")',
        },
      },
    },
  },
  {
    name: "audit_context_status",
    description:
      "Show orientation status and list functions analyzed so far without loading any prose.",
    inputSchema: {
      type: "object",
      properties: {
        outDir: { type: "string" },
        stateDir: { type: "string" },
      },
    },
  },
];

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function okResult(payload) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    isError: false,
  };
}

function errResult(message) {
  return {
    content: [{ type: "text", text: String(message) }],
    isError: true,
  };
}

async function resolveState(args) {
  const cwd = process.cwd();
  const outDir = typeof args?.outDir === "string" && args.outDir.trim() !== ""
    ? args.outDir
    : "audit-context";
  const stateDir =
    typeof args?.stateDir === "string" && args.stateDir.trim() !== ""
      ? safeInsideCwd(cwd, args.stateDir, "stateDir")
      : await defaultStateDir(cwd, outDir);
  return { cwd, outDir, stateDir };
}

async function callTool(name, args) {
  const { cwd, outDir, stateDir } = await resolveState(args ?? {});
  switch (name) {
    case "audit_context_save_orientation": {
      const res = await saveOrientation(stateDir, args?.orientation);
      return okResult({ ok: true, ...res });
    }
    case "audit_context_save_record": {
      const res = await saveRecord(stateDir, args?.record, { cwd, checkFile: true });
      return okResult({ ok: true, ...res, deadline: getDeadlineState() });
    }
    case "audit_context_synthesis_packet": {
      const packet = await buildSynthesisPacket(stateDir);
      return okResult({ ...packet, deadline: getDeadlineState() });
    }
    case "audit_context_finalize": {
      const maxFiles =
        typeof args?.maxFiles === "number" && Number.isInteger(args.maxFiles) && args.maxFiles > 0
          ? args.maxFiles
          : DEFAULT_MAX_FUNCTION_FILES;
      const maxBytes =
        typeof args?.maxBytes === "number" && Number.isInteger(args.maxBytes) && args.maxBytes >= 1024
          ? args.maxBytes
          : DEFAULT_MAX_FILE_BYTES;
      const findingsOut =
        typeof args?.findingsOut === "string" && args.findingsOut.trim() !== ""
          ? args.findingsOut
          : null;
      const finalized = await finalizeAuditOutputs(cwd, outDir, stateDir, {
        maxFiles,
        maxBytes,
        findingsOut,
      });
      return okResult({
        ok: true,
        analyzedCount: finalized.packet.analyzedCount,
        unenforcedAssumptions: finalized.packet.unenforcedAssumptions.length,
        openQuestions: finalized.packet.openQuestions.length,
        functions: finalized.functions,
        dossierFiles: finalized.dossierFiles,
        findingsWritten: finalized.findingsWritten,
        findingsFiles: finalized.findingsFiles,
      });
    }
    case "audit_context_status": {
      const orientation = await loadOrientation(stateDir);
      const records = await loadRecords(stateDir);
      return okResult({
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
      });
    }
    default:
      return errResult(`Unknown tool: ${name}`);
  }
}

async function handleRequest(msg) {
  const { id, method, params } = msg;
  if (id === undefined || id === null) {
    // Notification (e.g. notifications/initialized) — no reply
    return;
  }
  try {
    switch (method) {
      case "initialize": {
        const requested =
          typeof params?.protocolVersion === "string"
            ? params.protocolVersion
            : PROTOCOL_VERSION;
        send({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: requested,
            capabilities: { tools: {} },
            serverInfo: SERVER_INFO,
          },
        });
        return;
      }
      case "ping":
        send({ jsonrpc: "2.0", id, result: {} });
        return;
      case "tools/list":
        send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
        return;
      case "tools/call": {
        const result = await callTool(params?.name, params?.arguments);
        send({ jsonrpc: "2.0", id, result });
        return;
      }
      default:
        send({
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${String(method)}` },
        });
    }
  } catch (error) {
    if (method === "tools/call") {
      send({
        jsonrpc: "2.0",
        id,
        result: errResult(error instanceof Error ? error.message : String(error)),
      });
    } else {
      send({
        jsonrpc: "2.0",
        id,
        error: {
          code: -32603,
          message: error instanceof Error ? error.message : String(error),
        },
      });
    }
  }
}

async function main() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      send({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      continue;
    }
    await handleRequest(parsed);
  }
}

void main();
