import {
  detectHasBut,
  evaluateCommand,
  evaluateFileContent,
  evaluateFilePath,
  runAstGrepScan,
} from "../../.rules/hooks/policy.ts";

interface PiToolCallEvent {
  readonly toolName: string;
  readonly input: Record<string, unknown>;
}

interface PiToolResultEvent {
  readonly toolName: string;
  readonly input: Record<string, unknown>;
  readonly content?: readonly unknown[];
  readonly details?: unknown;
}

interface PiContext {
  readonly cwd?: string;
}

interface PiExtensionApi {
  readonly on: (
    event: string,
    handler: (
      event: PiToolCallEvent & PiToolResultEvent,
      ctx: PiContext,
    ) => Promise<unknown> | unknown,
  ) => void;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export default function drktghRulesExtension(pi: PiExtensionApi): void {
  pi.on("tool_call", (event) => {
    if (event.toolName === "bash") {
      const cmd = asString(event.input["command"]) ?? "";
      const decision = evaluateCommand(cmd, { hasBut: detectHasBut() });
      if (!decision.allow) {
        return { block: true, reason: decision.reason };
      }
      return undefined;
    }

    if (
      event.toolName === "read" ||
      event.toolName === "write" ||
      event.toolName === "edit"
    ) {
      const filePath =
        asString(event.input["path"]) ?? asString(event.input["file_path"]) ?? "";
      if (filePath.length > 0) {
        const decision = evaluateFilePath(filePath);
        if (!decision.allow) {
          return { block: true, reason: decision.reason };
        }
      }
      if (event.toolName === "write" || event.toolName === "edit") {
        for (const key of [
          "content",
          "newString",
          "newText",
          "replacement",
          "new_string",
        ] as const) {
          const text = asString(event.input[key]);
          if (text !== undefined && text.length > 0) {
            const contentDecision = evaluateFileContent(text, filePath || undefined);
            if (!contentDecision.allow) {
              return { block: true, reason: contentDecision.reason };
            }
          }
        }
      }
    }

    return undefined;
  });

  pi.on("tool_result", (event, ctx) => {
    if (event.toolName !== "write" && event.toolName !== "edit") {
      return undefined;
    }
    const filePath =
      asString(event.input["path"]) ?? asString(event.input["file_path"]) ?? "";
    if (filePath.length === 0) {
      return undefined;
    }
    const repoRoot = ctx.cwd ?? process.cwd();
    const scan = runAstGrepScan(repoRoot, filePath);
    if (!scan.ok) {
      const existingContent = Array.isArray(event.content) ? event.content : [];
      const existingDetails =
        typeof event.details === "object" && event.details !== null
          ? (event.details as Record<string, unknown>)
          : {};
      return {
        content: [
          ...existingContent,
          {
            type: "text",
            text: `\n[drktgh/rules] ast-grep violations detected:\n${scan.output}`,
          },
        ],
        details: {
          ...existingDetails,
          astGrepViolations: scan.output,
        },
      };
    }
    return undefined;
  });
}
