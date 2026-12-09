/**
 * One safe line explaining why the Personal service stopped. Exception payloads can carry protected file content,
 * so only fixed fields are reported: error name, errno code and syscall, a repository source location, and the message
 * of a plain Error whose text is short ordinary prose (this repository's own fixed messages).
 */
export function describeStartupFailure(error: unknown): string {
  if (!(error instanceof Error)) return "unknown non-error failure";
  const { code, syscall, cmd } = error as NodeJS.ErrnoException & { cmd?: unknown };
  const parts = [/^[A-Za-z]{1,64}$/u.test(error.name) ? error.name : "Error"];
  const errno = typeof code === "string" && /^[A-Z0-9_]{2,64}$/u.test(code);
  if (errno) parts.push(code);
  if (typeof syscall === "string" && /^[a-z0-9_]{1,32}$/u.test(syscall)) parts.push(`syscall=${syscall}`);
  // Parser, validator, system and child-process messages may quote their input, so their text is never printed.
  if (error.constructor === Error && !errno && syscall === undefined && cmd === undefined && isPlainProse(error.message)) {
    parts.push(`"${error.message}"`);
  }
  const frame = /\/(packages\/[a-z]+\/dist\/[A-Za-z0-9._-]+\.js:\d+)/u.exec(error.stack?.slice(error.stack.indexOf("\n    at ")) ?? "");
  if (frame) parts.push(`at ${frame[1]}`);
  if (/^Audit anchor /u.test(error.message)) parts.push("(see docs/personal-deployment.md, Audit anchor one event behind)");
  return parts.join(" ");
}

function isPlainProse(message: string): boolean {
  // No quotes, braces or line breaks, and no unbroken run long enough to be a key or token.
  return /^[A-Za-z0-9 .,;:()/_-]{1,200}$/u.test(message) && !/[A-Za-z0-9_/-]{32,}/u.test(message);
}
