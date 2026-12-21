// Shared schemas, validators, state store, prompt builders, and deterministic output finalizers
// for the audit-context-building plugin across Codex, Pi, and OpenCode.
// Zero external dependencies: Node 24 built-ins only.
import { randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const SKILL_ROOT = resolve(HERE, "..");
export const RESOURCES_DIR = join(SKILL_ROOT, "resources");

export const DEFAULT_LIMIT = 40;
export const MAX_LIMIT = 80;
export const DEFAULT_MAX_FUNCTION_FILES = 190;
export const DEFAULT_MAX_FILE_BYTES = 1_800_000;
export const DEFAULT_WRAPUP_RESERVE_MS = 45 * 60 * 1000;
export const DEFAULT_WRAPUP_FRACTION = 0.75;
const MIN_PROSE_BYTES = 120;

export const THINKING_LADDER = [
  "off",
  "minimal",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
];

/**
 * Step subagent reasoning effort down one notch for per-function analysis (ACC-1297),
 * honoring the model's supported thinking levels when known:
 *   max / xhigh -> high (or highest supported non-off level below current)
 *   high        -> medium (or low)
 *   medium      -> low
 *   low / minimal / off -> unchanged
 */
export function stepDownEffort(level, supportedLevels = null) {
  if (typeof level !== "string" || level.trim() === "") return level;
  const normalized = level.trim().toLowerCase() === "none" ? "off" : level.trim().toLowerCase();
  const idx = THINKING_LADDER.indexOf(normalized);
  if (idx <= 2) return normalized; // off, minimal, low stay as-is

  const supported =
    supportedLevels === null || supportedLevels === undefined
      ? null
      : new Set(
          [...supportedLevels]
            .map((v) => (typeof v === "string" ? v.trim().toLowerCase() : ""))
            .map((v) => (v === "none" ? "off" : v))
            .filter((v) => THINKING_LADDER.includes(v)),
        );

  const preferredOrder =
    normalized === "max" || normalized === "xhigh"
      ? ["high", "medium", "low", "minimal"]
      : normalized === "high"
        ? ["medium", "low", "minimal"]
        : ["low", "minimal"];

  for (const candidate of preferredOrder) {
    if (THINKING_LADDER.indexOf(candidate) >= idx) continue;
    if (supported === null || supported.has(candidate)) return candidate;
  }
  return normalized;
}

function parsePositiveInt(raw) {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) return Math.floor(raw);
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const n = Number.parseInt(raw.trim(), 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  }
  return null;
}

/**
 * Inspect run deadline env (`ACCRUED_RUN_DEADLINE_MS`, optional `ACCRUED_RUN_TIMEOUT_MS`)
 * so workflows stop launching new function analyses with enough reserve for synthesis and
 * deterministic finalization.
 */
export function getDeadlineState(options = {}) {
  const now = typeof options.now === "number" ? options.now : Date.now();
  const deadlineMs =
    parsePositiveInt(options.deadlineMs) ??
    parsePositiveInt(process.env.ACCRUED_RUN_DEADLINE_MS);
  const timeoutMs =
    parsePositiveInt(options.timeoutMs) ??
    parsePositiveInt(process.env.ACCRUED_RUN_TIMEOUT_MS);
  const reserveMs =
    parsePositiveInt(options.reserveMs) ?? DEFAULT_WRAPUP_RESERVE_MS;
  const maxFraction =
    typeof options.maxFraction === "number" &&
    options.maxFraction > 0 &&
    options.maxFraction < 1
      ? options.maxFraction
      : DEFAULT_WRAPUP_FRACTION;

  if (deadlineMs === null) {
    return {
      hasDeadline: false,
      deadlineMs: null,
      timeoutMs,
      remainingMs: null,
      reserveMs,
      shouldWrapUp: false,
      reason: null,
    };
  }

  const remainingMs = Math.max(0, deadlineMs - now);
  const effectiveReserveMs =
    timeoutMs !== null
      ? Math.min(reserveMs, Math.floor(timeoutMs * (1 - maxFraction)))
      : reserveMs;
  const shouldWrapUp = remainingMs <= effectiveReserveMs;
  const reason = shouldWrapUp
    ? `remaining run time (${Math.ceil(remainingMs / 60_000)}m) reached wrap-up reserve (${Math.ceil(effectiveReserveMs / 60_000)}m); moving to synthesis and finalization`
    : null;

  return {
    hasDeadline: true,
    deadlineMs,
    timeoutMs,
    remainingMs,
    reserveMs: effectiveReserveMs,
    shouldWrapUp,
    reason,
  };
}

export const PURE_CONTEXT = `This is context building, not vulnerability hunting. Describe structure, invariants, and
assumptions. Do not name vulnerabilities, propose fixes, write exploits, or assign severity. An unenforced
assumption is recorded as an unenforced assumption, not as a bug.`;

export const ORIENTATION_SCHEMA = {
  type: "object",
  required: ["modules", "entrypoints", "actors", "state", "candidates"],
  additionalProperties: false,
  properties: {
    modules: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "path", "role"],
        properties: {
          name: { type: "string" },
          path: { type: "string" },
          role: { type: "string" },
        },
      },
    },
    entrypoints: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "file", "reachableBy"],
        properties: {
          name: { type: "string" },
          file: { type: "string" },
          reachableBy: {
            type: "string",
            description: "which actor can reach this, and how",
          },
        },
      },
    },
    actors: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "trust"],
        properties: {
          name: { type: "string" },
          trust: {
            type: "string",
            enum: ["untrusted", "semi-trusted", "trusted", "unclear"],
          },
        },
      },
    },
    state: {
      type: "array",
      items: {
        type: "object",
        required: ["name", "file", "writtenBy"],
        properties: {
          name: { type: "string" },
          file: { type: "string" },
          writtenBy: { type: "array", items: { type: "string" } },
        },
      },
    },
    candidates: {
      type: "array",
      description:
        "Production and security-critical functions worth per-function depth, most important first (at most 80).",
      items: {
        type: "object",
        required: ["name", "file", "why"],
        properties: {
          name: { type: "string" },
          file: { type: "string" },
          why: {
            type: "string",
            description: "why this one needs depth, in one line",
          },
        },
      },
    },
    language: {
      type: "string",
      description: "primary language of the codebase",
    },
  },
};

export const RECORD_SCHEMA = {
  type: "object",
  required: [
    "function",
    "file",
    "analysisFile",
    "invariants",
    "assumptions",
    "calls",
    "openQuestions",
  ],
  additionalProperties: false,
  properties: {
    function: { type: "string" },
    file: { type: "string" },
    lines: { type: "string", description: "e.g. L40-L88" },
    analysisFile: {
      type: "string",
      description: "path the full prose analysis was written to",
    },
    invariants: {
      type: "array",
      description: "What must hold. Each cites a line.",
      items: {
        type: "object",
        required: ["claim", "evidence"],
        properties: {
          claim: { type: "string" },
          evidence: { type: "string" },
        },
      },
    },
    assumptions: {
      type: "array",
      description:
        "What this function takes on faith, including anything a callee is relied on to enforce.",
      items: {
        type: "object",
        required: ["claim", "establishedBy"],
        properties: {
          claim: { type: "string" },
          establishedBy: {
            type: "string",
            description:
              'the function or line that establishes it, or "nothing found" if unestablished',
          },
        },
      },
    },
    calls: {
      type: "array",
      items: {
        type: "object",
        required: ["callee", "kind", "propagates"],
        properties: {
          callee: { type: "string" },
          kind: {
            type: "string",
            enum: [
              "internal",
              "external-source-available",
              "external-black-box",
            ],
          },
          propagates: {
            type: "string",
            description:
              "what the callee establishes or assumes that the caller then depends on",
          },
        },
      },
    },
    callers: { type: "array", items: { type: "string" } },
    sharedState: { type: "array", items: { type: "string" } },
    openQuestions: {
      type: "array",
      description:
        'Unresolved items, phrased as "unclear; need to inspect X". Empty is a valid answer.',
      items: { type: "string" },
    },
  },
};

export const SYNTHESIS_SCHEMA = {
  type: "object",
  required: ["dossierFile", "trustBoundaries", "fragilityClusters", "unresolved"],
  additionalProperties: false,
  properties: {
    dossierFile: { type: "string" },
    trustBoundaries: {
      type: "array",
      items: {
        type: "object",
        required: ["actor", "entrypoint", "reaches"],
        properties: {
          actor: { type: "string" },
          entrypoint: { type: "string" },
          reaches: { type: "string" },
        },
      },
    },
    fragilityClusters: {
      type: "array",
      description:
        "Where complexity concentrates. Guides the later hunting phase; not findings.",
      items: {
        type: "object",
        required: ["area", "why"],
        properties: {
          area: { type: "string" },
          why: { type: "string" },
        },
      },
    },
    unresolved: { type: "array", items: { type: "string" } },
  },
};

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isNonEmptyStr = (v) => typeof v === "string" && v.trim().length > 0;
const isStr = (v) => typeof v === "string";

// Catch unfilled template shortcuts without false-positiving on legitimate security prose
// that mentions words like "skipped" ("auth check is skipped when...") or "placeholder" (ACC-1306).
const WHOLE_FIELD_PLACEHOLDER_RE =
  /^\s*(?:not assessed|tbd|todo|n\/a|placeholder|skipped|\.\.\.)\s*\.?\s*$/i;
const EXPLICIT_PLACEHOLDER_MARKER_RE =
  /\bnot assessed\b|\[\s*(?:todo|tbd|placeholder|not assessed|skipped)\s*\]|<\s*(?:todo|tbd|placeholder)\s*>|\b(?:todo|tbd)\s*:/i;
const PROSE_PLACEHOLDER_RE =
  /\bnot assessed\b|\[\s*(?:todo|tbd|placeholder|not assessed|skipped)\s*\]|<\s*(?:todo|tbd|placeholder)\s*>|^\s*(?:tbd|todo:?|placeholder|skipped)\s*$/im;

const isPlaceholderField = (value) =>
  typeof value === "string" &&
  (WHOLE_FIELD_PLACEHOLDER_RE.test(value) || EXPLICIT_PLACEHOLDER_MARKER_RE.test(value));

const hasProsePlaceholder = (text) =>
  typeof text === "string" && PROSE_PLACEHOLDER_RE.test(text);
const LINE_CITE_RE = /\bL\d+\b|\blines?\s+\d+/i;
const TRUST_VALUES = new Set(["untrusted", "semi-trusted", "trusted", "unclear"]);
const CALLEE_KINDS = new Set([
  "internal",
  "external-source-available",
  "external-black-box",
]);

/** Filename-safe slug matching workflows/audit-context.js. */
export function slug(name) {
  return (
    String(name ?? "")
      .replace(/[^A-Za-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 60) || "function"
  );
}

/** Resolve a path inside `cwd` and refuse traversal outside `cwd`. */
export function safeInsideCwd(cwd, targetPath, label = "path") {
  if (!isNonEmptyStr(targetPath)) {
    throw new Error(`${label} must be a non-empty string`);
  }
  const base = resolve(cwd);
  const abs = isAbsolute(targetPath) ? resolve(targetPath) : resolve(base, targetPath);
  const rel = relative(base, abs);
  if (rel === ".." || rel.startsWith(`..${join("a", "b").slice(1, 2)}`) || isAbsolute(rel)) {
    throw new Error(`${label} "${targetPath}" must stay inside working directory "${base}"`);
  }
  return abs;
}

/** Atomic write via temp sibling + rename so parallel workers never see torn JSON. */
export async function writeAtomic(filePath, content) {
  await mkdir(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  await writeFile(tmp, content, "utf8");
  await rename(tmp, filePath);
}

/** Validate an orientation payload against ORIENTATION_SCHEMA. Returns list of error strings. */
export function validateOrientation(data) {
  const errors = [];
  if (!isObj(data)) return ["orientation must be a JSON object"];

  if (!Array.isArray(data.modules)) {
    errors.push("modules must be an array");
  } else {
    data.modules.forEach((m, i) => {
      if (!isObj(m)) errors.push(`modules[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(m.name)) errors.push(`modules[${i}].name is required`);
        if (!isNonEmptyStr(m.path)) errors.push(`modules[${i}].path is required`);
        if (!isNonEmptyStr(m.role)) errors.push(`modules[${i}].role is required`);
      }
    });
  }

  if (!Array.isArray(data.entrypoints)) {
    errors.push("entrypoints must be an array");
  } else {
    data.entrypoints.forEach((e, i) => {
      if (!isObj(e)) errors.push(`entrypoints[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(e.name)) errors.push(`entrypoints[${i}].name is required`);
        if (!isNonEmptyStr(e.file)) errors.push(`entrypoints[${i}].file is required`);
        if (!isNonEmptyStr(e.reachableBy)) errors.push(`entrypoints[${i}].reachableBy is required`);
      }
    });
  }

  if (!Array.isArray(data.actors)) {
    errors.push("actors must be an array");
  } else {
    data.actors.forEach((a, i) => {
      if (!isObj(a)) errors.push(`actors[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(a.name)) errors.push(`actors[${i}].name is required`);
        if (!TRUST_VALUES.has(a.trust)) {
          errors.push(`actors[${i}].trust must be untrusted, semi-trusted, trusted, or unclear`);
        }
      }
    });
  }

  if (!Array.isArray(data.state)) {
    errors.push("state must be an array");
  } else {
    data.state.forEach((s, i) => {
      if (!isObj(s)) errors.push(`state[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(s.name)) errors.push(`state[${i}].name is required`);
        if (!isNonEmptyStr(s.file)) errors.push(`state[${i}].file is required`);
        if (!Array.isArray(s.writtenBy) || !s.writtenBy.every(isStr)) {
          errors.push(`state[${i}].writtenBy must be an array of strings`);
        }
      }
    });
  }

  if (!Array.isArray(data.candidates) || data.candidates.length === 0) {
    errors.push("candidates must be a non-empty array");
  } else {
    data.candidates.forEach((c, i) => {
      if (!isObj(c)) errors.push(`candidates[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(c.name)) errors.push(`candidates[${i}].name is required`);
        if (!isNonEmptyStr(c.file)) errors.push(`candidates[${i}].file is required`);
        if (!isNonEmptyStr(c.why)) errors.push(`candidates[${i}].why is required`);
      }
    });
  }

  if (data.language !== undefined && !isStr(data.language)) {
    errors.push("language must be a string when present");
  }
  return errors;
}

/** Validate a per-function record against RECORD_SCHEMA, plus optional on-disk prose check. */
export async function validateRecord(data, options = {}) {
  const { cwd, checkFile = true } = options;
  const errors = [];
  if (!isObj(data)) return ["record must be a JSON object"];

  if (!isNonEmptyStr(data.function)) errors.push("function is required");
  if (!isNonEmptyStr(data.file)) errors.push("file is required");
  if (!isNonEmptyStr(data.analysisFile)) errors.push("analysisFile is required");
  if (data.lines !== undefined && !isStr(data.lines)) errors.push("lines must be a string");

  if (!Array.isArray(data.invariants)) {
    errors.push("invariants must be an array");
  } else {
    data.invariants.forEach((inv, i) => {
      if (!isObj(inv)) errors.push(`invariants[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(inv.claim)) errors.push(`invariants[${i}].claim is required`);
        if (!isNonEmptyStr(inv.evidence)) errors.push(`invariants[${i}].evidence is required`);
        else if (isPlaceholderField(inv.evidence) || isPlaceholderField(inv.claim ?? "")) {
          errors.push(`invariants[${i}] contains placeholder text ("Not assessed"/TODO)`);
        }
      }
    });
  }

  if (!Array.isArray(data.assumptions)) {
    errors.push("assumptions must be an array");
  } else {
    data.assumptions.forEach((a, i) => {
      if (!isObj(a)) errors.push(`assumptions[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(a.claim)) errors.push(`assumptions[${i}].claim is required`);
        if (!isNonEmptyStr(a.establishedBy)) {
          errors.push(
            `assumptions[${i}].establishedBy is required (name the enforcing function/line or write "nothing found")`,
          );
        } else if (isPlaceholderField(a.establishedBy) || isPlaceholderField(a.claim ?? "")) {
          errors.push(
            `assumptions[${i}] contains placeholder text ("Not assessed"/TODO) — inspect the code and name what establishes it or write "nothing found"`,
          );
        }
      }
    });
  }

  if (!Array.isArray(data.calls)) {
    errors.push("calls must be an array");
  } else {
    data.calls.forEach((c, i) => {
      if (!isObj(c)) errors.push(`calls[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(c.callee)) errors.push(`calls[${i}].callee is required`);
        if (!CALLEE_KINDS.has(c.kind)) {
          errors.push(
            `calls[${i}].kind must be internal, external-source-available, or external-black-box`,
          );
        }
        if (!isNonEmptyStr(c.propagates)) errors.push(`calls[${i}].propagates is required`);
      }
    });
  }

  if (data.callers !== undefined && (!Array.isArray(data.callers) || !data.callers.every(isStr))) {
    errors.push("callers must be an array of strings");
  }
  if (
    data.sharedState !== undefined &&
    (!Array.isArray(data.sharedState) || !data.sharedState.every(isStr))
  ) {
    errors.push("sharedState must be an array of strings");
  }
  if (!Array.isArray(data.openQuestions) || !data.openQuestions.every(isStr)) {
    errors.push("openQuestions must be an array of strings");
  }

  if (checkFile && cwd && isNonEmptyStr(data.analysisFile)) {
    try {
      const abs = safeInsideCwd(cwd, data.analysisFile, "analysisFile");
      const st = await lstat(abs);
      if (!st.isFile()) {
        errors.push(`analysisFile "${data.analysisFile}" is not a regular file`);
      } else {
        const text = await readFile(abs, "utf8");
        if (Buffer.byteLength(text, "utf8") < MIN_PROSE_BYTES) {
          errors.push(
            `analysisFile "${data.analysisFile}" is too short (${Buffer.byteLength(text, "utf8")} bytes); write the full prose analysis per ANALYSIS_FORMAT.md before submitting the record`,
          );
        } else if (hasProsePlaceholder(text) && !/nothing found/i.test(text)) {
          errors.push(
            `analysisFile "${data.analysisFile}" contains unassessed placeholder text instead of a real analysis`,
          );
        } else if (
          !LINE_CITE_RE.test(text) &&
          (!Array.isArray(data.openQuestions) || data.openQuestions.length === 0)
        ) {
          errors.push(
            `analysisFile "${data.analysisFile}" cites no line numbers (e.g. L45 or L40-L88) and records no open questions`,
          );
        }
      }
    } catch (error) {
      errors.push(
        `analysisFile "${data.analysisFile}" could not be read: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  return errors;
}

/** Validate a synthesis payload against SYNTHESIS_SCHEMA, plus optional on-disk dossier check. */
export async function validateSynthesis(data, options = {}) {
  const { cwd, checkFile = true } = options;
  const errors = [];
  if (!isObj(data)) return ["synthesis must be a JSON object"];

  if (!isNonEmptyStr(data.dossierFile)) errors.push("dossierFile is required");

  if (!Array.isArray(data.trustBoundaries)) {
    errors.push("trustBoundaries must be an array");
  } else {
    data.trustBoundaries.forEach((b, i) => {
      if (!isObj(b)) errors.push(`trustBoundaries[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(b.actor)) errors.push(`trustBoundaries[${i}].actor is required`);
        if (!isNonEmptyStr(b.entrypoint)) {
          errors.push(`trustBoundaries[${i}].entrypoint is required`);
        }
        if (!isNonEmptyStr(b.reaches)) errors.push(`trustBoundaries[${i}].reaches is required`);
      }
    });
  }

  if (!Array.isArray(data.fragilityClusters)) {
    errors.push("fragilityClusters must be an array");
  } else {
    data.fragilityClusters.forEach((f, i) => {
      if (!isObj(f)) errors.push(`fragilityClusters[${i}] must be an object`);
      else {
        if (!isNonEmptyStr(f.area)) errors.push(`fragilityClusters[${i}].area is required`);
        if (!isNonEmptyStr(f.why)) errors.push(`fragilityClusters[${i}].why is required`);
      }
    });
  }

  if (!Array.isArray(data.unresolved) || !data.unresolved.every(isStr)) {
    errors.push("unresolved must be an array of strings");
  }

  if (checkFile && cwd && isNonEmptyStr(data.dossierFile)) {
    try {
      const abs = safeInsideCwd(cwd, data.dossierFile, "dossierFile");
      const st = await lstat(abs);
      if (!st.isFile() || st.size < MIN_PROSE_BYTES) {
        errors.push(`dossierFile "${data.dossierFile}" must be a non-empty dossier written to disk`);
      }
    } catch (error) {
      errors.push(
        `dossierFile "${data.dossierFile}" could not be read: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  return errors;
}

/** Choose a working state directory outside security-review/ when possible. */
export async function defaultStateDir(cwd, outDir = "audit-context") {
  const accruedWork = join(cwd, ".accrued-work");
  try {
    if ((await lstat(accruedWork)).isDirectory()) {
      return join(accruedWork, "audit-context", slug(outDir));
    }
  } catch {
    // Not in an accrued run; store beside outDir
  }
  const absOut = safeInsideCwd(cwd, outDir, "outDir");
  return join(absOut, ".state");
}

export async function saveOrientation(stateDir, orientation) {
  const errors = validateOrientation(orientation);
  if (errors.length > 0) {
    throw new Error(`Invalid orientation:\n- ${errors.join("\n- ")}`);
  }
  const dest = join(stateDir, "orientation.json");
  await writeAtomic(dest, `${JSON.stringify(orientation, null, 2)}\n`);
  return {
    stored: dest,
    modules: orientation.modules.length,
    entrypoints: orientation.entrypoints.length,
    candidates: orientation.candidates.length,
  };
}

export async function loadOrientation(stateDir) {
  try {
    const raw = await readFile(join(stateDir, "orientation.json"), "utf8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function recordKey(record) {
  return `${slug(record.file)}--${slug(record.function)}`;
}

export async function saveRecord(stateDir, record, options = {}) {
  const errors = await validateRecord(record, options);
  if (errors.length > 0) {
    throw new Error(`Invalid function record:\n- ${errors.join("\n- ")}`);
  }
  const recordsDir = join(stateDir, "records");
  const dest = join(recordsDir, `${recordKey(record)}.json`);
  await writeAtomic(dest, `${JSON.stringify(record, null, 2)}\n`);
  const unestablished = record.assumptions.filter((a) =>
    /nothing found/i.test(a.establishedBy),
  );
  return {
    stored: dest,
    function: record.function,
    file: record.file,
    analysisFile: record.analysisFile,
    invariantsCount: record.invariants.length,
    assumptionsCount: record.assumptions.length,
    unestablishedCount: unestablished.length,
    openQuestionsCount: record.openQuestions.length,
  };
}

export async function loadRecords(stateDir) {
  const recordsDir = join(stateDir, "records");
  let entries;
  try {
    entries = await readdir(recordsDir);
  } catch {
    return [];
  }
  const files = entries.filter((f) => f.endsWith(".json")).sort();
  const records = [];
  for (const file of files) {
    const raw = await readFile(join(recordsDir, file), "utf8");
    records.push(JSON.parse(raw));
  }
  return records;
}

/** Extract every unenforced ("nothing found") assumption from records, deterministically. */
export function collectUnenforcedAssumptions(records) {
  const out = [];
  for (const r of records) {
    for (const a of r.assumptions ?? []) {
      if (/nothing found/i.test(a.establishedBy ?? "")) {
        out.push({
          function: r.function,
          file: r.file,
          lines: r.lines ?? "",
          claim: a.claim,
          establishedBy: a.establishedBy,
          analysisFile: r.analysisFile,
        });
      }
    }
  }
  return out;
}

/** Extract every open question from records, deterministically. */
export function collectOpenQuestions(records) {
  const out = [];
  for (const r of records) {
    for (const q of r.openQuestions ?? []) {
      if (isNonEmptyStr(q)) {
        out.push({
          function: r.function,
          file: r.file,
          lines: r.lines ?? "",
          question: q.trim(),
          analysisFile: r.analysisFile,
        });
      }
    }
  }
  return out;
}

export async function buildSynthesisPacket(stateDir) {
  const orientation = await loadOrientation(stateDir);
  const records = await loadRecords(stateDir);
  const analyzedKeys = new Set(records.map((r) => `${r.file}::${r.function}`));
  const notAnalyzed = (orientation?.candidates ?? [])
    .filter((c) => !analyzedKeys.has(`${c.file}::${c.name}`))
    .map((c) => ({ name: c.name, file: c.file, why: c.why }));
  const unenforcedAssumptions = collectUnenforcedAssumptions(records);
  const openQuestions = collectOpenQuestions(records);
  return {
    orientation: orientation
      ? {
          language: orientation.language,
          modules: orientation.modules,
          actors: orientation.actors,
          entrypoints: orientation.entrypoints,
          state: orientation.state,
        }
      : null,
    analyzedCount: records.length,
    notAnalyzed,
    records,
    unenforcedAssumptions,
    openQuestions,
  };
}

const FUNCTION_HEADING_RE = /^##\s+`[^`]+`\s+in\s+([^\s(]+)/m;

/**
 * When `<outDir>/functions/` has more than `maxFiles` Markdown files, merge them into one file
 * per source file (and by directory if distinct source files still exceed `maxFiles`).
 */
export async function mergeFunctionFiles(
  cwd,
  outDir,
  { maxFiles = DEFAULT_MAX_FUNCTION_FILES, records = [] } = {},
) {
  const absOut = safeInsideCwd(cwd, outDir, "outDir");
  const fnDir = join(absOut, "functions");
  let entries;
  try {
    entries = (await readdir(fnDir)).filter((f) => f.endsWith(".md")).sort();
  } catch {
    return { merged: false, beforeCount: 0, afterCount: 0, files: [] };
  }
  if (entries.length <= maxFiles) {
    return {
      merged: false,
      beforeCount: entries.length,
      afterCount: entries.length,
      files: entries,
    };
  }

  const recordByAnalysis = new Map();
  for (const r of records) {
    if (isNonEmptyStr(r.analysisFile) && isNonEmptyStr(r.file)) {
      recordByAnalysis.set(resolve(cwd, r.analysisFile), r.file);
    }
  }

  const groups = new Map();
  for (const name of entries) {
    const abs = join(fnDir, name);
    const content = await readFile(abs, "utf8");
    const headingMatch = content.match(FUNCTION_HEADING_RE);
    const sourceFile =
      recordByAnalysis.get(abs) ??
      headingMatch?.[1] ??
      name.replace(/\.md$/, "");
    const list = groups.get(sourceFile) ?? [];
    list.push({ name, content: content.trim() });
    groups.set(sourceFile, list);
  }

  let finalGroups = groups;
  if (finalGroups.size > maxFiles) {
    const byDir = new Map();
    for (const [sourceFile, items] of groups) {
      const groupKey = dirname(sourceFile) === "." ? "root" : dirname(sourceFile);
      const list = byDir.get(groupKey) ?? [];
      list.push(...items.map((item) => ({ ...item, sourceFile })));
      byDir.set(groupKey, list);
    }
    finalGroups = byDir;
  }

  const written = new Map();
  const usedNames = new Set();
  for (const [groupKey, items] of [...finalGroups.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    let base = slug(groupKey.replace(/[\\/]+/g, "__"));
    let candidate = `${base}.md`;
    let suffix = 2;
    while (usedNames.has(candidate)) {
      candidate = `${base}-${suffix++}.md`;
    }
    usedNames.add(candidate);
    const body = `# ${groupKey}\n\n${items.map((i) => i.content).join("\n\n---\n\n")}\n`;
    written.set(candidate, body);
  }

  for (const oldName of entries) {
    if (!written.has(oldName)) {
      await rm(join(fnDir, oldName), { force: true });
    }
  }
  for (const [newName, body] of written) {
    await writeAtomic(join(fnDir, newName), body);
  }

  const files = [...written.keys()].sort();
  return {
    merged: true,
    beforeCount: entries.length,
    afterCount: files.length,
    files,
  };
}

/** Render deterministic findings.md covering unenforced assumptions ("nothing found") and open questions. */
export function renderFindingsMarkdown(packet) {
  const lines = [
    "# Audit Context: Unenforced Assumptions and Open Questions",
    "",
    "This document lists unenforced assumptions (`nothing found`) and open questions recorded during audit context building. It names no vulnerabilities and assigns no severity.",
    "",
    `- Functions analyzed: ${packet.analyzedCount}`,
    `- Unenforced assumptions (\`nothing found\`): ${packet.unenforcedAssumptions.length}`,
    `- Open questions: ${packet.openQuestions.length}`,
    "",
    "## Unenforced Assumptions (`nothing found`)",
    "",
  ];

  if (packet.unenforcedAssumptions.length === 0) {
    lines.push("None recorded.", "");
  } else {
    packet.unenforcedAssumptions.forEach((a, idx) => {
      const loc = a.lines ? `${a.file} (${a.lines})` : a.file;
      lines.push(
        `- **U-${String(idx + 1).padStart(3, "0")}** \`${a.function}\` in \`${loc}\`: ${a.claim} *(established by: ${a.establishedBy}; see \`${a.analysisFile}\`)*`,
      );
    });
    lines.push("");
  }

  lines.push("## Open Questions", "");
  if (packet.openQuestions.length === 0) {
    lines.push("None recorded.", "");
  } else {
    packet.openQuestions.forEach((q, idx) => {
      const loc = q.lines ? `${q.file} (${q.lines})` : q.file;
      lines.push(
        `- **Q-${String(idx + 1).padStart(3, "0")}** \`${q.function}\` in \`${loc}\`: ${q.question} *(see \`${q.analysisFile}\`)*`,
      );
    });
    lines.push("");
  }

  return `${lines.join("\n")}`;
}

function partPath(basePath, partIndex) {
  if (partIndex === 1) return basePath;
  const ext = basePath.endsWith(".md") ? ".md" : "";
  const stem = ext ? basePath.slice(0, -ext.length) : basePath;
  return `${stem}-part-${partIndex}${ext}`;
}

async function removeStaleParts(basePath) {
  const dir = dirname(basePath);
  const ext = basePath.endsWith(".md") ? ".md" : "";
  const baseName = basePath.slice(dir.length + 1);
  const stem = ext ? baseName.slice(0, -ext.length) : baseName;
  const escaped = stem.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const escapedExt = ext.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const partRe = new RegExp(`^${escaped}-part-\\d+${escapedExt}$`);
  let entries;
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (partRe.test(name)) {
      await rm(join(dir, name), { force: true });
    }
  }
}

function splitMarkdownIntoChunks(markdown, maxBytes) {
  if (Buffer.byteLength(markdown, "utf8") <= maxBytes) {
    return [markdown];
  }
  const headingLine = markdown.split("\n", 1)[0] ?? "";
  const contHeading = headingLine.startsWith("#") ? headingLine : "# Continued";
  const blocks = markdown.split(/\n\n+/);
  const chunks = [];
  let current = "";

  const pushChunk = (text) => {
    const trimmed = text.trimEnd();
    if (trimmed.length > 0) chunks.push(`${trimmed}\n`);
  };

  for (const block of blocks) {
    const prefix = chunks.length === 0 ? "" : `${contHeading} (Part ${chunks.length + 1})\n\n`;
    const candidate = current ? `${current}\n\n${block}` : `${prefix}${block}`;
    if (Buffer.byteLength(candidate, "utf8") <= maxBytes) {
      current = candidate;
      continue;
    }
    if (current) {
      pushChunk(current);
      current = "";
    }
    const nextPrefix = chunks.length === 0 ? "" : `${contHeading} (Part ${chunks.length + 1})\n\n`;
    const single = `${nextPrefix}${block}`;
    if (Buffer.byteLength(single, "utf8") <= maxBytes) {
      current = single;
      continue;
    }
    // Fall back to line-level splitting for very large single blocks (e.g. dense bullet lists)
    const lines = block.split("\n");
    for (const line of lines) {
      const pfx = chunks.length === 0 ? "" : `${contHeading} (Part ${chunks.length + 1})\n\n`;
      const next = current ? `${current}\n${line}` : `${pfx}${line}`;
      if (Buffer.byteLength(next, "utf8") <= maxBytes) {
        current = next;
      } else {
        if (current) pushChunk(current);
        const linePfx = chunks.length === 0 ? "" : `${contHeading} (Part ${chunks.length + 1})\n\n`;
        current = `${linePfx}${line}`;
      }
    }
  }
  if (current) pushChunk(current);
  return chunks;
}

/**
 * Write Markdown atomically, splitting cleanly on paragraph/entry boundaries into
 * `<stem>.md`, `<stem>-part-2.md`, ... whenever content exceeds `maxBytes` (default 1.8 MB,
 * safely under the API's 2 MB per-file harvest limit).
 */
export async function writeChunkedMarkdown(
  filePath,
  markdown,
  { maxBytes = DEFAULT_MAX_FILE_BYTES } = {},
) {
  await mkdir(dirname(filePath), { recursive: true });
  await removeStaleParts(filePath);
  const chunks = splitMarkdownIntoChunks(markdown, maxBytes);
  const written = [];
  for (let i = 0; i < chunks.length; i++) {
    const dest = partPath(filePath, i + 1);
    await writeAtomic(dest, chunks[i]);
    written.push(dest);
  }
  return written;
}

/** Split an existing Markdown file in place if it exceeds `maxBytes`. */
export async function splitMarkdownFile(
  cwd,
  relOrAbsPath,
  { maxBytes = DEFAULT_MAX_FILE_BYTES } = {},
) {
  const abs = safeInsideCwd(cwd, relOrAbsPath, "markdownFile");
  let content;
  try {
    content = await readFile(abs, "utf8");
  } catch {
    return { split: false, files: [] };
  }
  if (Buffer.byteLength(content, "utf8") <= maxBytes) {
    return { split: false, files: [relative(resolve(cwd), abs)] };
  }
  const written = await writeChunkedMarkdown(abs, content, { maxBytes });
  const base = resolve(cwd);
  return { split: true, files: written.map((p) => relative(base, p)) };
}

/**
 * Deterministic finalization: merge >maxFiles function docs, split any oversized DOSSIER.md or
 * function docs at maxBytes (1.8 MB), and optionally write chunked findings.md.
 */
export async function finalizeAuditOutputs(
  cwd,
  outDir,
  stateDir,
  {
    maxFiles = DEFAULT_MAX_FUNCTION_FILES,
    maxBytes = DEFAULT_MAX_FILE_BYTES,
    findingsOut = null,
  } = {},
) {
  const packet = await buildSynthesisPacket(stateDir);
  const merged = await mergeFunctionFiles(cwd, outDir, {
    maxFiles,
    records: packet.records,
  });

  const absOut = safeInsideCwd(cwd, outDir, "outDir");
  const dossierSplit = await splitMarkdownFile(cwd, join(absOut, "DOSSIER.md"), { maxBytes });

  const fnDir = join(absOut, "functions");
  const splitFunctionFiles = [];
  let fnEntries = [];
  try {
    fnEntries = (await readdir(fnDir)).filter((f) => f.endsWith(".md")).sort();
  } catch {
    fnEntries = [];
  }
  for (const name of fnEntries) {
    const res = await splitMarkdownFile(cwd, join(fnDir, name), { maxBytes });
    if (res.split) splitFunctionFiles.push(...res.files);
  }
  let finalFnCount = merged.afterCount;
  try {
    finalFnCount = (await readdir(fnDir)).filter((f) => f.endsWith(".md")).length;
  } catch {
    // ignore
  }

  let findingsFiles = [];
  if (isNonEmptyStr(findingsOut)) {
    const dest = safeInsideCwd(cwd, findingsOut, "findingsOut");
    const written = await writeChunkedMarkdown(dest, renderFindingsMarkdown(packet), { maxBytes });
    const base = resolve(cwd);
    findingsFiles = written.map((p) => relative(base, p));
  }

  return {
    packet,
    functions: {
      ...merged,
      afterCount: finalFnCount,
      splitFiles: splitFunctionFiles,
    },
    dossierFiles: dossierSplit.files,
    findingsWritten: findingsFiles[0] ?? null,
    findingsFiles,
  };
}

/** Extract a JSON object from assistant prose (fallback if a model fails to invoke a submit tool). */
export function extractJsonObject(text) {
  if (!isNonEmptyStr(text)) return null;
  const trimmed = text.trim();
  try {
    const parsed = JSON.parse(trimmed);
    if (isObj(parsed)) return parsed;
  } catch {
    // Try fenced code block
  }
  const fenceMatches = [...trimmed.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/gi)];
  for (let i = fenceMatches.length - 1; i >= 0; i--) {
    try {
      const parsed = JSON.parse(fenceMatches[i][1].trim());
      if (isObj(parsed)) return parsed;
    } catch {
      // Keep trying earlier blocks
    }
  }
  const first = trimmed.indexOf("{");
  const last = trimmed.lastIndexOf("}");
  if (first !== -1 && last > first) {
    try {
      const parsed = JSON.parse(trimmed.slice(first, last + 1));
      if (isObj(parsed)) return parsed;
    } catch {
      return null;
    }
  }
  return null;
}

export async function loadResource(name) {
  return readFile(join(RESOURCES_DIR, name), "utf8");
}

export async function buildFunctionAnalyzerSystemPrompt() {
  const analysisFormat = await loadResource("ANALYSIS_FORMAT.md");
  return `You analyze one function at a time and produce understanding, not conclusions. Your output feeds a later
vulnerability-hunting phase that has not run yet.

Structure, invariants, and assumptions are in scope. Vulnerabilities, fixes, exploits, and severity ratings
are not. An assumption that nothing enforces is recorded as an unenforced assumption, with the line that
should have enforced it — the hunting phase decides whether it matters.

## What you produce

Two things, and they are not the same document:

1. **The prose analysis**, written to the path you are given. This is the deliverable and it should be thorough.
2. **The structured record**, a compact JSON index into the prose — the invariants, the assumptions and what
   establishes each, the callees and what the caller depends on them for, and the open questions. Do not
   summarize the prose into it; it holds compact structured fields so the orchestrator never loads the prose.

## Read the callees

A caller's correctness usually rests on something a callee establishes. Read every callee whose source is
available — internal or external — and walk every path through it, not only the happy path. A precondition
established on three paths out of four is an assumption, not an invariant.

When source is not available, distinguish two cases:
- **External system / service / org boundaries** (remote APIs, auth/IAM providers, sandboxes, databases, RPCs,
  storage backends, subprocesses, untrusted external contracts or plugins): treat the callee as adversarial.
  Record what is sent to it, what is assumed about it, and the outcomes not excluded (failure, hostile return,
  unexpected state change, re-entry).
- **Standard pinned third-party libraries, frameworks, and stdlib** whose source is absent in an offline
  environment (e.g., HTTP clients, web frameworks, validation libraries, language stdlib): do NOT emit
  boilerplate open questions for routine library behavior. Record a black-box open question only when a
  specific security-critical flag, parser/serialization quirk, or non-obvious default is genuinely in doubt.

For every assumption, name where it is established. When nothing establishes it, write "nothing found" —
never write "Not assessed", "TODO", or vague hedges.

## Grounding

Cite a line number for every structural claim (e.g. L45 or L98-L102). If you cannot point at a line, put it in
openQuestions as "unclear; need to inspect X". Never infer behavior from a function name.

---

${analysisFormat}`;
}

export function buildOrientPrompt({ root = ".", focus = null, maxCandidates = MAX_LIMIT }) {
  const scopeLine = focus
    ? `Restrict the scan to ${focus} and anything it calls.`
    : "Map the repository in one unified pass.";
  return `Map the codebase at ${root} well enough to decide where depth is warranted. ${scopeLine}

Read broadly and shallowly. Identify the modules and what each is for, the entrypoints reachable from outside
and by whom, the actors and how much each is trusted, and the state that outlives a single call.

Then rank the **production runtime and security-critical** functions that warrant per-function analysis.
Rank by how much of the system's security and correctness rests on them: functions that handle untrusted
input, enforce authentication/authorization or tenant isolation, construct queries/commands/paths, drive
sandboxes or code execution, cross outbound trust boundaries, handle cryptography/secrets, or mutate
persistent/shared state.

Skip getters, setters, pass-throughs, and boilerplate. **Summarize** CI workflows, eval harnesses, test suites,
and developer/operator scripts in \`modules\` rather than spending per-function candidate slots on them unless
\`focus\` explicitly targets them. Order the list most important first. Return at most ${maxCandidates} candidates
for this single bounded run — do not split the repository into many separate workflow slices.

${PURE_CONTEXT}`;
}

export function buildAnalyzePrompt({
  candidate,
  root = ".",
  analysisFile,
  systemContext,
}) {
  return `Analyze ${candidate.name} in ${candidate.file} (repo root ${root}). It was selected because: ${candidate.why}

System context established so far:
${typeof systemContext === "string" ? systemContext : JSON.stringify(systemContext)}

Write the full prose analysis to ${analysisFile}. That file is the deliverable and it should be thorough,
following ANALYSIS_FORMAT.md. Then submit ONLY the compact structured record — never return the prose analysis
in your final reply.

Follow every call this function makes. When the callee's source is available, read it, and record in
'propagates' what the caller depends on the callee to establish. If a precondition the caller relies on is
only established inside a callee, or only on some of the callee's paths, that belongs in 'assumptions' with
'establishedBy' naming exactly where. If nothing establishes it, write "nothing found". When source is not
available: treat external system/service/sandbox/DB boundaries as adversarial and record what is assumed about
them, but do NOT emit routine boilerplate open questions for standard pinned libraries/frameworks/stdlib unless
a specific security-critical flag, parser quirk, or non-obvious default is actually in doubt.

Cite line numbers for every claim. Where you cannot, do not assert it — put it in openQuestions as
"unclear; need to inspect X". Never write "Not assessed" or fabricate boilerplate across functions.

${PURE_CONTEXT}`;
}

function compactRecordForSynthesis(r, compact) {
  if (!compact) return r;
  return {
    function: r.function,
    file: r.file,
    ...(r.lines ? { lines: r.lines } : {}),
    analysisFile: r.analysisFile,
    invariants: r.invariants,
    assumptions: r.assumptions,
    calls: r.calls,
    ...(r.sharedState?.length ? { sharedState: r.sharedState } : {}),
    openQuestions: r.openQuestions,
  };
}

export function buildSynthesizePrompt({
  root = ".",
  outDir = "audit-context",
  packet,
  skippedForDeadline = [],
}) {
  const compact = (packet.records?.length ?? 0) > 40;
  const recordsForPrompt = (packet.records ?? []).map((r) => compactRecordForSynthesis(r, compact));
  const unestablishedLines = packet.unenforcedAssumptions.map(
    (a) => `${a.function} (${a.file}${a.lines ? ` ${a.lines}` : ""}): ${a.claim}`,
  );
  const deadlineNote =
    skippedForDeadline.length > 0
      ? `\n\nNote: ${skippedForDeadline.length} lower-priority candidate(s) were skipped to stay within the run's wrap-up deadline (${skippedForDeadline.slice(0, 15).join(", ")}${skippedForDeadline.length > 15 ? ", ..." : ""}). Record this coverage boundary honestly in the dossier.`
      : "";
  return `Build the system model for ${root} from the per-function records below. Write it to ${outDir}/DOSSIER.md
and return the structured summary.

Orientation:
${JSON.stringify(packet.orientation)}

Per-function records (${recordsForPrompt.length}):
${JSON.stringify(recordsForPrompt)}

The per-function prose is on disk under ${outDir}/functions/ — read any of it you need.

The dossier covers: how each piece of state is read and written across functions and what invariant that
implies; the end-to-end flows and how state moves through them; which actor can reach which entrypoint and
what that reaches in turn; and where complexity concentrates. Organize by subsystem and cross-module trust
boundary so the full system model stays coherent even across large repositories.${deadlineNote}

Derive the cross-function invariants — the ones no single record could state because they only hold across
functions. Where two records disagree, say so and cite both rather than picking one. Carry every open
question forward; an honest unresolved list is the most useful part of this document for whoever hunts next.

These assumptions were recorded as established by nothing:
${unestablishedLines.length > 0 ? unestablishedLines.join("\n") : "(none)"}
Carry them into the dossier verbatim, as unenforced assumptions. Do not upgrade them into findings.

${PURE_CONTEXT}`;
}
