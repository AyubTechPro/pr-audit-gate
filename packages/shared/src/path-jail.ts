import fs from "node:fs";
import path from "node:path";

export class PathJailError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode = 403) {
    super(message);
    this.name = "PathJailError";
    this.statusCode = statusCode;
  }
}

export interface WalkLimits {
  maxDepth: number;
  maxFiles: number;
  maxFileBytes: number;
}

export const DEFAULT_WALK_LIMITS: WalkLimits = {
  maxDepth: 12,
  maxFiles: 1000,
  maxFileBytes: 1_048_576 // 1 MB
};

function isContainedInRoot(realTarget: string, realRoot: string): boolean {
  if (realTarget === realRoot) {
    return true;
  }
  const normalizedRoot = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  return realTarget.startsWith(normalizedRoot);
}

/**
 * Resolves a requested path against an explicit allowlist of root directories.
 * Enforces both lexical resolution, fs.realpath containment, and directory-only checks
 * to defeat relative traversal (`../`), prefix collisions (`/root-evil`), symlinks,
 * and file-target ENOTDIR crashes.
 */
export function resolveJailedPath(
  candidatePath: string,
  allowedRoots: string[],
  options: { requireDirectory?: boolean } = {}
): string {
  const requireDirectory = options.requireDirectory ?? true;

  if (!candidatePath || candidatePath.includes("\0")) {
    throw new PathJailError("Invalid target path", 400);
  }
  if (allowedRoots.length === 0) {
    throw new PathJailError("No allowed scan roots configured", 500);
  }

  const realRoots = allowedRoots
    .filter((root) => fs.existsSync(root))
    .map((root) => fs.realpathSync(path.resolve(root)));

  if (realRoots.length === 0) {
    throw new PathJailError("Configured scan roots do not exist", 500);
  }

  const resolvedCandidate = path.isAbsolute(candidatePath)
    ? path.resolve(candidatePath)
    : path.resolve(realRoots[0]!, candidatePath);

  if (!fs.existsSync(resolvedCandidate)) {
    throw new PathJailError("Requested target path does not exist", 404);
  }

  const realCandidate = fs.realpathSync(resolvedCandidate);

  const permitted = realRoots.some((root) => isContainedInRoot(realCandidate, root));
  if (!permitted) {
    throw new PathJailError("Path traversal or symlink escape blocked by path jail", 403);
  }

  if (requireDirectory && !fs.statSync(realCandidate).isDirectory()) {
    throw new PathJailError("Target path must be a directory", 400);
  }

  return realCandidate;
}

/**
 * Safe recursive file walker that skips symlinks, enforces realpath containment,
 * and caps directory depth, file count, and individual file size to prevent DoS.
 */
export function walkJailedFiles(
  rootDir: string,
  extensions: Set<string>,
  limits: Partial<WalkLimits> = {}
): string[] {
  const maxDepth = limits.maxDepth ?? DEFAULT_WALK_LIMITS.maxDepth;
  const maxFiles = limits.maxFiles ?? DEFAULT_WALK_LIMITS.maxFiles;
  const maxFileBytes = limits.maxFileBytes ?? DEFAULT_WALK_LIMITS.maxFileBytes;

  const realRoot = fs.realpathSync(path.resolve(rootDir));
  if (!fs.statSync(realRoot).isDirectory()) {
    throw new PathJailError("Scan root must be a directory", 400);
  }

  const results: string[] = [];
  const ignoredDirs = new Set(["node_modules", ".git", "dist", ".venv", "__pycache__", ".next"]);

  const visit = (currentDir: string, depth: number): void => {
    if (depth > maxDepth) {
      throw new PathJailError(`Directory nesting exceeds maximum depth (${maxDepth})`, 413);
    }

    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!ignoredDirs.has(entry.name)) {
          visit(fullPath, depth + 1);
        }
        continue;
      }
      if (!entry.isFile()) {
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if (!extensions.has(ext)) {
        continue;
      }
      const realFile = fs.realpathSync(fullPath);
      if (!isContainedInRoot(realFile, realRoot)) {
        continue;
      }
      const stat = fs.statSync(realFile);
      if (stat.size > maxFileBytes) {
        throw new PathJailError(
          `File "${entry.name}" exceeds maximum scan size (${maxFileBytes} bytes)`,
          413
        );
      }
      if (results.length >= maxFiles) {
        throw new PathJailError(`Target repository exceeds maximum file count (${maxFiles})`, 413);
      }
      results.push(realFile);
    }
  };

  visit(realRoot, 0);
  return results.sort();
}
