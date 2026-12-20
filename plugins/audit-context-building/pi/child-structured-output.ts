// Child-session structured-output extension for Pi subagents spawned by pi/audit-context.ts.
// Registers a single terminating tool matching the active phase (orient | analyze | synthesize),
// validates the submission against audit-context-lib.mjs (including on-disk prose/dossier checks),
// persists the validated JSON to AUDIT_CONTEXT_OUT_FILE, and returns `terminate: true` so the
// child exits cleanly without an extra LLM turn.
// Zero third-party imports: Node built-ins + ../skills/audit-context-building/scripts/audit-context-lib.mjs.
import {
  ORIENTATION_SCHEMA,
  RECORD_SCHEMA,
  SYNTHESIS_SCHEMA,
  validateOrientation,
  validateRecord,
  validateSynthesis,
  writeAtomic,
} from "../skills/audit-context-building/scripts/audit-context-lib.mjs";

type ToolDef = {
  readonly name: string;
  readonly label: string;
  readonly description: string;
  readonly promptSnippet?: string;
  readonly promptGuidelines?: readonly string[];
  readonly parameters: Record<string, unknown>;
  readonly execute: (
    toolCallId: string,
    params: unknown,
    signal: AbortSignal | undefined,
    onUpdate: unknown,
    ctx: { readonly cwd?: string },
  ) => Promise<{
    readonly content: readonly { readonly type: "text"; readonly text: string }[];
    readonly details: Record<string, unknown>;
    readonly isError?: boolean;
    readonly terminate?: boolean;
  }>;
};

type PiExtensionAPI = {
  registerTool(tool: ToolDef): void;
};

export default function auditContextChildExtension(pi: PiExtensionAPI): void {
  const phase = process.env["AUDIT_CONTEXT_PHASE"] ?? "analyze";
  const outFile = process.env["AUDIT_CONTEXT_OUT_FILE"];
  const configuredCwd = process.env["AUDIT_CONTEXT_CWD"];

  if (phase === "orient") {
    pi.registerTool({
      name: "submit_orientation",
      label: "Submit Orientation",
      description:
        "Submit the final Phase 1 orientation JSON (modules, entrypoints, actors, state, ranked candidates). Call this once you have finished mapping the target.",
      promptSnippet: "Submit the structured codebase orientation and end this phase",
      promptGuidelines: [
        "Call submit_orientation as your final action once orientation is complete.",
      ],
      parameters: ORIENTATION_SCHEMA,
      async execute(_id, params) {
        const errors = validateOrientation(params);
        if (errors.length > 0) {
          return {
            content: [
              {
                type: "text",
                text: `Orientation validation failed — fix these errors and call submit_orientation again:\n- ${errors.join("\n- ")}`,
              },
            ],
            details: { ok: false, errors },
            isError: true,
          };
        }
        if (outFile) {
          await writeAtomic(outFile, `${JSON.stringify(params, null, 2)}\n`);
        }
        return {
          content: [
            {
              type: "text",
              text: "Orientation accepted. Do not call any more tools; reply briefly with 'Done.'",
            },
          ],
          details: { ok: true, data: params },
          terminate: true,
        };
      },
    });
    return;
  }

  if (phase === "synthesize") {
    pi.registerTool({
      name: "submit_synthesis",
      label: "Submit Synthesis",
      description:
        "Submit the final Phase 3 synthesis JSON after writing DOSSIER.md to disk.",
      promptSnippet: "Verify DOSSIER.md on disk and submit the structured synthesis",
      promptGuidelines: [
        "Write DOSSIER.md first, then call submit_synthesis as your final action.",
      ],
      parameters: SYNTHESIS_SCHEMA,
      async execute(_id, params, _signal, _onUpdate, ctx) {
        const cwd = configuredCwd ?? ctx?.cwd ?? process.cwd();
        const errors = await validateSynthesis(params, { cwd, checkFile: true });
        if (errors.length > 0) {
          return {
            content: [
              {
                type: "text",
                text: `Synthesis validation failed — fix these errors and call submit_synthesis again:\n- ${errors.join("\n- ")}`,
              },
            ],
            details: { ok: false, errors },
            isError: true,
          };
        }
        if (outFile) {
          await writeAtomic(outFile, `${JSON.stringify(params, null, 2)}\n`);
        }
        return {
          content: [
            {
              type: "text",
              text: "Synthesis accepted. Do not call any more tools; reply briefly with 'Done.'",
            },
          ],
          details: { ok: true, data: params },
          terminate: true,
        };
      },
    });
    return;
  }

  pi.registerTool({
    name: "submit_record",
    label: "Submit Function Analysis Record",
    description:
      "Validate and submit the compact per-function RECORD_SCHEMA JSON after writing the full prose analysis to analysisFile on disk.",
    promptSnippet: "Verify prose analysis on disk and submit the compact function record",
    promptGuidelines: [
      "Write the full prose analysis to analysisFile first, then call submit_record as your final action.",
      "Every assumption must name what establishes it or say 'nothing found' — never 'Not assessed'.",
    ],
    parameters: RECORD_SCHEMA,
    async execute(_id, params, _signal, _onUpdate, ctx) {
      const cwd = configuredCwd ?? ctx?.cwd ?? process.cwd();
      const errors = await validateRecord(params, { cwd, checkFile: true });
      if (errors.length > 0) {
        return {
          content: [
            {
              type: "text",
              text: `Record validation failed — fix these errors and call submit_record again:\n- ${errors.join("\n- ")}`,
            },
          ],
          details: { ok: false, errors },
          isError: true,
        };
      }
      if (outFile) {
        await writeAtomic(outFile, `${JSON.stringify(params, null, 2)}\n`);
      }
      return {
        content: [
          {
            type: "text",
            text: "Function record accepted. Do not call any more tools; reply briefly with 'Done.'",
          },
        ],
        details: { ok: true, data: params },
        terminate: true,
      };
    },
  });
}
