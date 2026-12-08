#!/usr/bin/env bun
import fs from "node:fs";
import path from "node:path";
import {
  buildSessionSummary,
  detectHasBut,
  evaluateCommand,
  evaluateFileContent,
  evaluateFilePath,
  runAstGrepScan,
} from "./policy.ts";

type HookFormat = "antigravity" | "claude";
type HookEvent = "PreToolUse" | "PostToolUse" | "Stop" | "SessionStart";

interface HookCliArgs {
  readonly format: HookFormat;
  readonly event: HookEvent;
}

function writeOut(text: string): void {
  process.stdout.write(`${text}\n`);
}

function writeErr(text: string): void {
  process.stderr.write(`${text}\n`);
}

function parseArgs(argv: readonly string[]): HookCliArgs {
  let format: HookFormat | undefined;
  let event: HookEvent | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === "--format" && (next === "antigravity" || next === "claude")) {
      format = next;
      i += 1;
      continue;
    }
    if (
      arg === "--event" &&
      (next === "PreToolUse" ||
        next === "PostToolUse" ||
        next === "Stop" ||
        next === "SessionStart")
    ) {
      event = next;
      i += 1;
    }
  }

  if (format === undefined || event === undefined) {
    throw new Error(
      "Usage: guard.ts --format <antigravity|claude> --event <PreToolUse|PostToolUse|Stop|SessionStart>",
    );
  }
  return { format, event };
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function findMarkerRoot(startDir: string): string | undefined {
  let current = path.resolve(startDir);
  while (true) {
    if (
      fs.existsSync(path.join(current, "sgconfig.yml")) ||
      fs.existsSync(path.join(current, ".rules.json"))
    ) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

function resolveRepoRoot(payload: Record<string, unknown>): string {
  const envDir = process.env["CLAUDE_PROJECT_DIR"];
  if (envDir !== undefined && envDir.length > 0) {
    return envDir;
  }
  const cwd = asString(payload["cwd"]);
  if (cwd !== undefined && cwd.length > 0) {
    return findMarkerRoot(cwd) ?? cwd;
  }
  const workspaces = payload["workspacePaths"];
  if (
    Array.isArray(workspaces) &&
    typeof workspaces[0] === "string" &&
    workspaces[0].length > 0
  ) {
    return workspaces[0];
  }
  return findMarkerRoot(process.cwd()) ?? process.cwd();
}

function extractToolInfo(
  payload: Record<string, unknown>,
  format: HookFormat,
): {
  readonly toolName: string;
  readonly toolArgs: Record<string, unknown>;
} {
  if (format === "antigravity") {
    const toolCall = asRecord(payload["toolCall"]);
    return {
      toolName: asString(toolCall?.["name"]) ?? "",
      toolArgs: asRecord(toolCall?.["args"]) ?? {},
    };
  }
  return {
    toolName: asString(payload["tool_name"]) ?? "",
    toolArgs: asRecord(payload["tool_input"]) ?? {},
  };
}

function extractShellCommand(toolArgs: Record<string, unknown>): string {
  return (
    asString(toolArgs["CommandLine"]) ??
    asString(toolArgs["command"]) ??
    ""
  );
}

function extractFilePath(toolArgs: Record<string, unknown>): string {
  return (
    asString(toolArgs["Path"]) ??
    asString(toolArgs["file_path"]) ??
    asString(toolArgs["notebook_path"]) ??
    asString(toolArgs["path"]) ??
    ""
  );
}

function isShellTool(toolName: string): boolean {
  return toolName === "run_command" || toolName === "Bash";
}

function isAnyFileTool(toolName: string): boolean {
  return (
    toolName === "read_file" ||
    toolName === "write_file" ||
    toolName === "edit_file" ||
    toolName === "Read" ||
    toolName === "Write" ||
    toolName === "Edit" ||
    toolName === "MultiEdit" ||
    toolName === "NotebookEdit"
  );
}

function isWriteFileTool(toolName: string): boolean {
  return (
    toolName === "write_file" ||
    toolName === "edit_file" ||
    toolName === "Write" ||
    toolName === "Edit" ||
    toolName === "MultiEdit" ||
    toolName === "NotebookEdit"
  );
}

function extractWriteContents(toolArgs: Record<string, unknown>): readonly string[] {
  const chunks: string[] = [];
  for (const key of [
    "Content",
    "content",
    "Replacement",
    "new_string",
    "new_source",
    "newText",
    "newString",
  ] as const) {
    const val = asString(toolArgs[key]);
    if (val !== undefined && val.length > 0) {
      chunks.push(val);
    }
  }
  for (const arrayKey of ["Edits", "edits"] as const) {
    const edits = toolArgs[arrayKey];
    if (!Array.isArray(edits)) {
      continue;
    }
    for (const item of edits) {
      const rec = asRecord(item);
      if (rec === undefined) {
        continue;
      }
      const rep =
        asString(rec["Replacement"]) ??
        asString(rec["replacement"]) ??
        asString(rec["new_string"]) ??
        asString(rec["newText"]) ??
        asString(rec["newString"]);
      if (rep !== undefined && rep.length > 0) {
        chunks.push(rep);
      }
    }
  }
  return chunks;
}

function handlePreToolUse(
  payload: Record<string, unknown>,
  format: HookFormat,
): number {
  const { toolName, toolArgs } = extractToolInfo(payload, format);

  if (isShellTool(toolName)) {
    const cmd = extractShellCommand(toolArgs);
    const decision = evaluateCommand(cmd, { hasBut: detectHasBut() });
    if (!decision.allow) {
      if (format === "antigravity") {
        writeOut(
          JSON.stringify({ decision: "deny", reason: decision.reason }),
        );
        return 0;
      }
      writeErr(decision.reason);
      return 2;
    }
  } else if (isAnyFileTool(toolName)) {
    const targetPath = extractFilePath(toolArgs);
    if (targetPath.length > 0) {
      const decision = evaluateFilePath(targetPath);
      if (!decision.allow) {
        if (format === "antigravity") {
          writeOut(
            JSON.stringify({ decision: "deny", reason: decision.reason }),
          );
          return 0;
        }
        writeErr(decision.reason);
        return 2;
      }
    }

    if (isWriteFileTool(toolName)) {
      for (const chunk of extractWriteContents(toolArgs)) {
        const contentDecision = evaluateFileContent(chunk, targetPath);
        if (!contentDecision.allow) {
          if (format === "antigravity") {
            writeOut(
              JSON.stringify({
                decision: "deny",
                reason: contentDecision.reason,
              }),
            );
            return 0;
          }
          writeErr(contentDecision.reason);
          return 2;
        }
      }
    }
  }

  if (format === "antigravity") {
    writeOut(JSON.stringify({ decision: "allow" }));
  }
  return 0;
}

function handlePostToolUse(
  payload: Record<string, unknown>,
  format: HookFormat,
  repoRoot: string,
): number {
  const { toolName, toolArgs } = extractToolInfo(payload, format);
  if (!isWriteFileTool(toolName)) {
    if (format === "antigravity") {
      writeOut("{}");
    }
    return 0;
  }

  const targetPath = extractFilePath(toolArgs);
  if (targetPath.length === 0) {
    if (format === "antigravity") {
      writeOut("{}");
    }
    return 0;
  }

  const scan = runAstGrepScan(repoRoot, targetPath);
  if (!scan.ok) {
    const msg = `AST violations detected by ast-grep in ${path.basename(targetPath)}:\n${scan.output}`;
    if (format === "antigravity") {
      writeOut(JSON.stringify({ overwriteResult: msg }));
      return 0;
    }
    writeErr(msg);
    return 2;
  }

  if (format === "antigravity") {
    writeOut("{}");
  }
  return 0;
}

function handleStop(
  payload: Record<string, unknown>,
  format: HookFormat,
  repoRoot: string,
): number {
  const alreadyContinued =
    format === "antigravity"
      ? payload["continuationActive"] === true
      : payload["stop_hook_active"] === true;

  if (alreadyContinued) {
    if (format === "antigravity") {
      writeOut(JSON.stringify({ decision: "allow" }));
    }
    return 0;
  }

  const scan = runAstGrepScan(repoRoot);
  if (!scan.ok) {
    const msg = `Fix ast-grep violations before finishing:\n${scan.output}`;
    if (format === "antigravity") {
      writeOut(JSON.stringify({ decision: "continue", reason: msg }));
      return 0;
    }
    writeErr(msg);
    return 2;
  }

  if (format === "antigravity") {
    writeOut(JSON.stringify({ decision: "allow" }));
  }
  return 0;
}

function handleSessionStart(format: HookFormat, repoRoot: string): number {
  const summary = buildSessionSummary(repoRoot);
  if (format === "antigravity") {
    writeOut(
      JSON.stringify({
        injectSteps: [
          {
            systemMessage: {
              systemMessage: summary,
            },
          },
        ],
      }),
    );
    return 0;
  }

  writeOut(summary);
  return 0;
}

function main(): number {
  const args = parseArgs(process.argv.slice(2));
  const stdinRaw = fs.readFileSync(0, "utf8").trim();
  const parsed: unknown = stdinRaw.length > 0 ? JSON.parse(stdinRaw) : {};
  const payload = asRecord(parsed) ?? {};
  const repoRoot = resolveRepoRoot(payload);

  switch (args.event) {
    case "PreToolUse":
      return handlePreToolUse(payload, args.format);
    case "PostToolUse":
      return handlePostToolUse(payload, args.format, repoRoot);
    case "Stop":
      return handleStop(payload, args.format, repoRoot);
    case "SessionStart":
      return handleSessionStart(args.format, repoRoot);
  }
}

try {
  process.exitCode = main();
} catch (err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  writeErr(`hook guard error: ${message}`);
  process.exitCode = 1;
}
