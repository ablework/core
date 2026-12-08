import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export type PolicyDecision =
  | { readonly allow: true }
  | { readonly allow: false; readonly reason: string };

export interface CommandEvalOptions {
  readonly hasBut: boolean;
}

const BANNED_GIT_WRITES = new Set<string>([
  "add",
  "commit",
  "push",
  "pull",
  "fetch",
  "checkout",
  "switch",
  "restore",
  "merge",
  "rebase",
  "reset",
  "revert",
  "clean",
  "stash",
  "cherry-pick",
]);

const BRANCH_VALUE_FLAGS = new Set<string>([
  "-l",
  "--list",
  "--contains",
  "--no-contains",
  "--merged",
  "--no-merged",
  "--format",
  "--sort",
  "--points-at",
]);

const BRANCH_NAME_PATTERN =
  /^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)\/[a-z0-9][a-z0-9-]*$/;

const SUBJECT_PATTERN =
  /^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9._/-]+\))?!?: .+$/;

const SECRET_EXACT_NAMES = new Set<string>([
  ".env",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
]);

const ALLOWED_ENV_NAMES = new Set<string>([
  ".env.example",
  ".env.sample",
  ".env.template",
]);

export const SECRET_ALLOW_MARKER = "rules:allow-secret";

interface SecretPatternSpec {
  readonly label: string;
  readonly regex: RegExp;
}

const SECRET_PATTERNS: readonly SecretPatternSpec[] = [
  {
    label: "GitHub token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/,
  },
  {
    label: "GitHub fine-grained PAT",
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
  },
  {
    label: "AWS access key ID",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    label: "Anthropic API key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
  },
  {
    label: "OpenAI API key",
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    label: "Stripe live key",
    regex: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/,
  },
  {
    label: "Slack token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    label: "Private key header",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
];

interface ShellSegment {
  readonly tokens: readonly string[];
  readonly pipedToNext: boolean;
}

function splitShellSegments(commandLine: string): readonly ShellSegment[] {
  const segments: ShellSegment[] = [];
  let tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  const flushToken = (): void => {
    if (current.length > 0) {
      tokens.push(current);
      current = "";
    }
  };

  const flushSegment = (pipedToNext: boolean): void => {
    flushToken();
    if (tokens.length > 0) {
      segments.push({ tokens, pipedToNext });
      tokens = [];
    }
  };

  for (let i = 0; i < commandLine.length; i += 1) {
    const ch = commandLine[i];
    if (ch === undefined) {
      continue;
    }

    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }

    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }

    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }

    if (!inSingle && !inDouble) {
      const next = commandLine[i + 1];
      const prev = commandLine[i - 1];
      if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
        flushSegment(false);
        i += 1;
        continue;
      }
      if (ch === "|" && next === "&") {
        flushSegment(true);
        i += 1;
        continue;
      }
      if (ch === "&" && next !== ">" && prev !== ">" && prev !== "<") {
        flushSegment(false);
        continue;
      }
      if (ch === "|") {
        flushSegment(true);
        continue;
      }
      if (ch === ";" || ch === "\n" || ch === "(" || ch === ")") {
        flushSegment(false);
        continue;
      }
      if (ch === "{" && !current.endsWith("$")) {
        flushSegment(false);
        continue;
      }
      if (ch === "}" && current.length === 0) {
        flushSegment(false);
        continue;
      }
      if (ch === " " || ch === "\t" || ch === "\r") {
        flushToken();
        continue;
      }
    }

    current += ch;
  }

  flushSegment(false);
  return segments;
}

const ENV_VALUE_FLAGS = new Set(["-u", "--unset", "-C", "--chdir", "-S", "--split-string"]);
const SUDO_VALUE_FLAGS = new Set(["-u", "--user", "-g", "--group", "-p", "--prompt", "-r", "--role", "-t", "--type", "-C", "--close-from"]);

function extractCommandAndArgs(tokens: readonly string[]): {
  readonly binary: string;
  readonly args: readonly string[];
} {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok === undefined) {
      break;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      continue;
    }
    if (tok === "nohup" || tok === "exec") {
      idx += 1;
      continue;
    }
    if (tok === "command") {
      const next = tokens[idx + 1];
      if (next === "-v" || next === "-V") {
        break;
      }
      idx += 1;
      if (next === "-p") {
        idx += 1;
      }
      continue;
    }
    if (tok === "env") {
      idx += 1;
      while (idx < tokens.length) {
        const flag = tokens[idx];
        if (flag === undefined || !flag.startsWith("-")) {
          break;
        }
        idx += 1;
        if (ENV_VALUE_FLAGS.has(flag)) {
          idx += 1;
        }
      }
      continue;
    }
    if (tok === "sudo") {
      idx += 1;
      while (idx < tokens.length) {
        const flag = tokens[idx];
        if (flag === undefined || !flag.startsWith("-")) {
          break;
        }
        idx += 1;
        if (SUDO_VALUE_FLAGS.has(flag)) {
          idx += 1;
        }
      }
      continue;
    }
    const base = path.posix.basename(tok);
    return { binary: base, args: tokens.slice(idx + 1) };
  }
  return { binary: "", args: [] };
}

function isStandaloneRedirection(tok: string): boolean {
  return /^\d*[<>]+$/.test(tok) || tok === "&>";
}

function isAttachedRedirection(tok: string): boolean {
  return /^\d*[<>]+.+$/.test(tok) || /^&>.+$/.test(tok);
}

function stripRedirectionTokens(tokens: readonly string[]): readonly string[] {
  const cleaned: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === undefined) {
      continue;
    }
    if (isStandaloneRedirection(tok)) {
      i += 1;
      continue;
    }
    if (isAttachedRedirection(tok)) {
      continue;
    }
    cleaned.push(tok);
  }
  return cleaned;
}

const BUT_GLOBAL_VALUE_FLAGS = new Set(["-C"]);

function extractButSubcommand(args: readonly string[]): {
  readonly subcommand: string;
  readonly rest: readonly string[];
} {
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === undefined) {
      continue;
    }
    if (BUT_GLOBAL_VALUE_FLAGS.has(tok)) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) {
      continue;
    }
    return { subcommand: tok, rest: args.slice(i + 1) };
  }
  return { subcommand: "", rest: [] };
}

function extractGitSubcommand(args: readonly string[]): {
  readonly subcommand: string;
  readonly rest: readonly string[];
} {
  const flagsWithValue = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === undefined) {
      continue;
    }
    if (flagsWithValue.has(tok)) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) {
      continue;
    }
    return { subcommand: tok, rest: args.slice(i + 1) };
  }
  return { subcommand: "", rest: [] };
}

function validateBranchName(name: string): PolicyDecision {
  if (!BRANCH_NAME_PATTERN.test(name)) {
    return {
      allow: false,
      reason: `Branch name "${name}" must match <type>/<kebab-slug> (e.g. feat/agent-hooks).`,
    };
  }
  return { allow: true };
}

function validateCommitSubject(message: string): PolicyDecision {
  const firstLine = (message.split("\n")[0] ?? "").replace(/\r$/, "");
  if (firstLine.startsWith("Merge ") || firstLine.startsWith("Revert ")) {
    return { allow: true };
  }
  if (
    !SUBJECT_PATTERN.test(firstLine) ||
    firstLine.endsWith(".") ||
    firstLine.length > 72
  ) {
    return {
      allow: false,
      reason: `Commit subject "${firstLine}" must follow Conventional Commits (<type>(<scope>): <imperative subject>, <= 72 chars, no trailing period).`,
    };
  }
  return { allow: true };
}

function isDangerousRmFlag(arg: string): boolean {
  if (arg === "-r" || arg === "-R" || arg === "--recursive") {
    return false;
  }
  return (
    /^-[A-Za-z]*[rR][A-Za-z]*f[A-Za-z]*$/.test(arg) ||
    /^-[A-Za-z]*f[A-Za-z]*[rR][A-Za-z]*$/.test(arg)
  );
}

function isDangerousRmTarget(arg: string): boolean {
  return (
    arg === "/" ||
    arg === "/*" ||
    arg === "/." ||
    arg === "//" ||
    arg === "~" ||
    arg === "~/" ||
    arg === "~/*" ||
    arg === "$HOME" ||
    arg === "${HOME}" ||
    (arg.startsWith("${HOME}/") && arg.length <= "${HOME}/".length + 1)
  );
}

function isForceFlag(arg: string): boolean {
  return (
    arg === "-f" ||
    arg === "--force" ||
    arg === "--with-force" ||
    arg === "--force-with-lease" ||
    arg.startsWith("--force-with-lease=") ||
    arg === "--force-if-includes"
  );
}

function targetsMainOrMaster(arg: string): boolean {
  const bare = arg.startsWith("+") ? arg.slice(1) : arg;
  return (
    bare === "main" ||
    bare === "master" ||
    bare.endsWith(":main") ||
    bare.endsWith(":master") ||
    bare === "refs/heads/main" ||
    bare === "refs/heads/master" ||
    bare.endsWith(":refs/heads/main") ||
    bare.endsWith(":refs/heads/master")
  );
}

function checkCatastrophicSegment(
  binary: string,
  args: readonly string[],
  nextBinary: string | undefined,
): PolicyDecision {
  if (binary === "rm") {
    const cleanArgs = stripRedirectionTokens(args);
    const hasRecursiveForce =
      cleanArgs.some((a) => isDangerousRmFlag(a)) ||
      (cleanArgs.some(
        (a) =>
          a === "-r" ||
          a === "-R" ||
          a === "--recursive" ||
          /^-[A-Za-z]*[rR][A-Za-z]*$/.test(a),
      ) &&
        cleanArgs.some(
          (a) =>
            a === "-f" ||
            a === "--force" ||
            /^-[A-Za-z]*f[A-Za-z]*$/.test(a),
        ));
    if (hasRecursiveForce) {
      for (const arg of cleanArgs) {
        if (isDangerousRmTarget(arg)) {
          return {
            allow: false,
            reason: `Catastrophic command blocked: "rm" targeting "${arg}".`,
          };
        }
      }
    }
  }

  if (
    (binary === "curl" || binary === "wget") &&
    nextBinary !== undefined &&
    (nextBinary === "sh" || nextBinary === "bash" || nextBinary === "zsh")
  ) {
    return {
      allow: false,
      reason: `Catastrophic/unsafe pipe blocked: "${binary} ... | ${nextBinary}".`,
    };
  }

  if (binary === "git" || binary === "but") {
    const cleanArgs = stripRedirectionTokens(args);
    const isPush =
      (binary === "git" && extractGitSubcommand(cleanArgs).subcommand === "push") ||
      (binary === "but" && extractButSubcommand(cleanArgs).subcommand === "push");
    const hasPlusRefspec = cleanArgs.some(
      (a) => a.startsWith("+") && a.length > 1 && targetsMainOrMaster(a),
    );
    const isForce =
      cleanArgs.some((a) => isForceFlag(a)) || hasPlusRefspec;
    const targetsMain = cleanArgs.some((a) => targetsMainOrMaster(a));
    if (isPush && isForce && targetsMain) {
      return {
        allow: false,
        reason: "Force-pushing directly to main/master is blocked.",
      };
    }
  }

  return { allow: true };
}

function hasCommitShortNFlag(args: readonly string[]): boolean {
  for (const tok of args) {
    if (tok === "--") {
      break;
    }
    if (tok === "--no-hooks" || tok === "--no-verify") {
      return true;
    }
    if (/^-[A-Za-z]*n[A-Za-z]*$/.test(tok)) {
      return true;
    }
  }
  return false;
}

const NEW_BRANCH_VALUE_FLAGS = new Set<string>([
  "-A",
  "--above",
  "-B",
  "--below",
  "-a",
  "--anchor",
  "--ref",
]);

function validateNewBranchArgs(branchArgs: readonly string[]): PolicyDecision {
  if (branchArgs.some((a) => a === "-h" || a === "--help")) {
    return { allow: true };
  }
  for (let i = 0; i < branchArgs.length; i += 1) {
    const tok = branchArgs[i];
    if (tok === undefined) {
      continue;
    }
    if (NEW_BRANCH_VALUE_FLAGS.has(tok)) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) {
      continue;
    }
    return validateBranchName(tok);
  }
  return { allow: true };
}

function evaluateButCommand(args: readonly string[]): PolicyDecision {
  const cleanArgs = stripRedirectionTokens(args);
  const { subcommand, rest } = extractButSubcommand(cleanArgs);

  if (
    (subcommand === "branch" || subcommand === "worktree") &&
    rest[0] === "new"
  ) {
    return validateNewBranchArgs(rest.slice(1));
  }

  if (subcommand === "commit") {
    let checkedFirstMessage = false;
    for (let i = 0; i < rest.length; i += 1) {
      const tok = rest[i];
      if (tok === undefined) {
        continue;
      }
      if (tok === "--") {
        break;
      }
      if (tok.startsWith("--branch=")) {
        const branchCheck = validateBranchName(tok.slice("--branch=".length));
        if (!branchCheck.allow) {
          return branchCheck;
        }
        continue;
      }
      if (tok.startsWith("-b") && tok.length > 2) {
        const branchCheck = validateBranchName(tok.slice(2));
        if (!branchCheck.allow) {
          return branchCheck;
        }
        continue;
      }
      if (tok === "-b" || tok === "--branch") {
        const branchName = rest[i + 1];
        if (branchName !== undefined && !branchName.startsWith("-")) {
          const branchCheck = validateBranchName(branchName);
          if (!branchCheck.allow) {
            return branchCheck;
          }
          i += 1;
        }
        continue;
      }
      if (tok.startsWith("--message=")) {
        if (!checkedFirstMessage) {
          checkedFirstMessage = true;
          const msgCheck = validateCommitSubject(tok.slice("--message=".length));
          if (!msgCheck.allow) {
            return msgCheck;
          }
        }
        continue;
      }
      if (tok.startsWith("-m") && tok.length > 2) {
        if (!checkedFirstMessage) {
          checkedFirstMessage = true;
          const msgCheck = validateCommitSubject(tok.slice(2));
          if (!msgCheck.allow) {
            return msgCheck;
          }
        }
        continue;
      }
      if (tok === "-m" || tok === "--message") {
        const msg = rest[i + 1];
        if (msg !== undefined) {
          if (!checkedFirstMessage) {
            checkedFirstMessage = true;
            const msgCheck = validateCommitSubject(msg);
            if (!msgCheck.allow) {
              return msgCheck;
            }
          }
          i += 1;
        }
      }
    }
  }

  return { allow: true };
}

function isReadOnlyGitWorktree(rest: readonly string[]): boolean {
  if (rest.some((a) => a === "-h" || a === "--help")) {
    return true;
  }
  for (const tok of rest) {
    if (tok === "--") {
      return false;
    }
    if (tok.startsWith("-")) {
      continue;
    }
    return tok === "list";
  }
  return false;
}

function isReadOnlyGitBranch(rest: readonly string[]): boolean {
  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok === undefined) {
      continue;
    }
    if (tok === "--") {
      return i === rest.length - 1;
    }
    if (BRANCH_VALUE_FLAGS.has(tok)) {
      i += 1;
      continue;
    }
    if (
      tok === "-a" ||
      tok === "--all" ||
      tok === "-r" ||
      tok === "--remotes" ||
      tok === "--show-current" ||
      tok === "-v" ||
      tok === "-vv" ||
      tok === "--verbose" ||
      tok.startsWith("--list=") ||
      tok.startsWith("--contains=") ||
      tok.startsWith("--no-contains=") ||
      tok.startsWith("--merged=") ||
      tok.startsWith("--no-merged=") ||
      tok.startsWith("--format=") ||
      tok.startsWith("--sort=") ||
      tok.startsWith("--points-at=")
    ) {
      continue;
    }
    return false;
  }
  return true;
}

function extractShellDashCScript(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === undefined) {
      continue;
    }
    if (tok === "--") {
      break;
    }
    if (tok === "-c" || /^-[A-Za-z]*c[A-Za-z]*$/.test(tok)) {
      return args[i + 1];
    }
    if (!tok.startsWith("-")) {
      break;
    }
  }
  return undefined;
}

function evaluateCommandInternal(
  commandLine: string,
  options: CommandEvalOptions,
  depth: number,
): PolicyDecision {
  const segments = splitShellSegments(commandLine);

  for (let idx = 0; idx < segments.length; idx += 1) {
    const seg = segments[idx];
    if (seg === undefined) {
      continue;
    }
    const { binary, args } = extractCommandAndArgs(seg.tokens);
    if (binary.length === 0) {
      continue;
    }

    if (
      depth < 4 &&
      (binary === "sh" || binary === "bash" || binary === "zsh")
    ) {
      const innerScript = extractShellDashCScript(stripRedirectionTokens(args));
      if (innerScript !== undefined && innerScript.length > 0) {
        const innerDecision = evaluateCommandInternal(
          innerScript,
          options,
          depth + 1,
        );
        if (!innerDecision.allow) {
          return innerDecision;
        }
      }
    }

    const nextSeg = seg.pipedToNext ? segments[idx + 1] : undefined;
    const nextBinary =
      nextSeg !== undefined ? extractCommandAndArgs(nextSeg.tokens).binary : undefined;

    const catastrophic = checkCatastrophicSegment(binary, args, nextBinary);
    if (!catastrophic.allow) {
      return catastrophic;
    }

    if (
      (binary === "git" || binary === "but") &&
      args.some((a) => a === "--no-hooks" || a === "--no-verify")
    ) {
      return {
        allow: false,
        reason: "Bypassing hooks via --no-hooks or --no-verify is blocked.",
      };
    }

    if (binary === "git") {
      const cleanArgs = stripRedirectionTokens(args);
      const { subcommand, rest } = extractGitSubcommand(cleanArgs);
      if (subcommand === "commit" && hasCommitShortNFlag(rest)) {
        return {
          allow: false,
          reason: "Bypassing hooks via commit -n/--no-verify is blocked.",
        };
      }
      if (options.hasBut) {
        if (BANNED_GIT_WRITES.has(subcommand)) {
          return {
            allow: false,
            reason: `Raw "git ${subcommand}" is blocked because GitButler ("but") is active. Use "but" instead (see .rules/core/git-butler-skill/SKILL.md).`,
          };
        }
        if (subcommand === "branch" && !isReadOnlyGitBranch(rest)) {
          return {
            allow: false,
            reason:
              'Mutating "git branch" is blocked because GitButler ("but") is active. Use "but branch new <type>/<slug>" instead.',
          };
        }
        if (subcommand === "worktree" && !isReadOnlyGitWorktree(rest)) {
          return {
            allow: false,
            reason:
              'Mutating "git worktree" is blocked because GitButler ("but") is active. Use "but worktree new <type>/<slug>" or "but worktree remove <name>" instead.',
          };
        }
      }
    }

    if (binary === "but") {
      const cleanArgs = stripRedirectionTokens(args);
      const { subcommand, rest } = extractButSubcommand(cleanArgs);
      if (subcommand === "commit" && hasCommitShortNFlag(rest)) {
        return {
          allow: false,
          reason: "Bypassing hooks via but commit -n/--no-hooks is blocked.",
        };
      }
      const butCheck = evaluateButCommand(args);
      if (!butCheck.allow) {
        return butCheck;
      }
    }
  }

  return { allow: true };
}

/**
 * Evaluates a shell command line against GitButler, hook-integrity, branch,
 * commit-subject, and catastrophic-command policies.
 */
export function evaluateCommand(
  commandLine: string,
  options: CommandEvalOptions,
): PolicyDecision {
  return evaluateCommandInternal(commandLine, options, 0);
}

/**
 * Detects whether GitButler (`but`) should be enforced, honoring
 * `RULES_ASSUME_BUT=1|0` overrides before probing `PATH`.
 */
export function detectHasBut(): boolean {
  const override = process.env["RULES_ASSUME_BUT"];
  if (override === "1") {
    return true;
  }
  if (override === "0") {
    return false;
  }
  return spawnSync("which", ["but"], { encoding: "utf8" }).status === 0;
}

/**
 * Blocks reads/writes to sensitive secret files while permitting safe templates
 * such as `.env.example`, `.env.sample`, and `.env.template`.
 */
export function evaluateFilePath(filePath: string): PolicyDecision {
  const normalized = filePath.replace(/\\/g, "/");
  const base = path.posix.basename(normalized).toLowerCase();

  if (ALLOWED_ENV_NAMES.has(base)) {
    return { allow: true };
  }

  if (
    SECRET_EXACT_NAMES.has(base) ||
    base.startsWith(".env.") ||
    base.endsWith(".pem") ||
    base.endsWith(".key")
  ) {
    return {
      allow: false,
      reason: `Access to sensitive secret file "${base}" is blocked by policy.`,
    };
  }

  return { allow: true };
}

/**
 * Scans proposed file or edit content for high-confidence credential/key leaks.
 * Lines containing `rules:allow-secret` are exempted for intentional test fixtures.
 */
export function evaluateFileContent(
  content: string,
  filePath?: string,
): PolicyDecision {
  const lines = content.split(/\r?\n/);
  const target =
    filePath !== undefined && filePath.length > 0
      ? path.basename(filePath)
      : "content";

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === undefined || line.includes(SECRET_ALLOW_MARKER)) {
      continue;
    }
    for (const spec of SECRET_PATTERNS) {
      if (spec.regex.test(line)) {
        return {
          allow: false,
          reason: `Blocked potential ${spec.label} secret in ${target} (line ${i + 1}). Remove the credential, read it from environment variables, or add '${SECRET_ALLOW_MARKER}' on that line if it is an intentional test fixture.`,
        };
      }
    }
  }

  return { allow: true };
}

/**
 * Runs `ast-grep scan --error` in `repoRoot` (optionally scoped to `targetFile`).
 * Returns `{ ok: true, output: "" }` when `sgconfig.yml` or `ast-grep` is absent.
 */
export function runAstGrepScan(
  repoRoot: string,
  targetFile?: string,
): { readonly ok: boolean; readonly output: string } {
  const configPath = path.join(repoRoot, "sgconfig.yml");
  if (!fs.existsSync(configPath)) {
    return { ok: true, output: "" };
  }

  let bin: string | undefined;
  const primary = spawnSync("which", ["ast-grep"], { encoding: "utf8" });
  if (primary.status === 0) {
    bin = "ast-grep";
  } else {
    const sgVersion = spawnSync("sg", ["--version"], { encoding: "utf8" });
    if (
      sgVersion.status === 0 &&
      (sgVersion.stdout ?? "").includes("ast-grep")
    ) {
      bin = "sg";
    }
  }
  if (bin === undefined) {
    return { ok: true, output: "" };
  }

  const args = ["scan", "--error"];
  if (targetFile !== undefined && targetFile.length > 0) {
    const resolved = path.isAbsolute(targetFile)
      ? targetFile
      : path.resolve(repoRoot, targetFile);
    if (!fs.existsSync(resolved)) {
      return { ok: true, output: "" };
    }
    args.push(resolved);
  }

  const res = spawnSync(bin, args, {
    cwd: repoRoot,
    encoding: "utf8",
  });
  const combined = `${res.stdout ?? ""}\n${res.stderr ?? ""}`.trim();
  return {
    ok: res.status === 0,
    output: combined,
  };
}

/**
 * Builds a concise SessionStart context reminder from `.rules.json` (if present).
 */
export function buildSessionSummary(repoRoot: string): string {
  const manifestPath = path.join(repoRoot, ".rules.json");
  if (fs.existsSync(manifestPath)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      if (typeof parsed === "object" && parsed !== null) {
        const obj = parsed as Record<string, unknown>;
        const stacks = Array.isArray(obj["stacks"])
          ? obj["stacks"].filter((s): s is string => typeof s === "string")
          : [];
        const tsLinter =
          typeof obj["tsLinter"] === "string" ? obj["tsLinter"] : undefined;
        const linterNote =
          tsLinter !== undefined ? ` | TS linter: ${tsLinter}` : "";
        return [
          `drktgh/rules active (stacks: ${stacks.join(", ") || "core"}${linterNote}).`,
          "Mandatory: use `but` for VCS writes (no raw `git` writes or `--no-hooks`), `<type>/<slug>` branches, Conventional Commits, and run `ast-grep scan --error` + tests before finishing.",
        ].join(" ");
      }
    } catch {
      // Fall through to generic reminder if manifest is unreadable
    }
  }

  return "drktgh/rules active: use `but` for VCS mutations, `<type>/<slug>` branches, Conventional Commits, and run `ast-grep scan --error` + tests before finishing.";
}
