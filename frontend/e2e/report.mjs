import { closeSync, constants, fstatSync, fsyncSync, openSync, readSync, writeFileSync } from "node:fs";

export const MAX_REPORT_BYTES = 2 * 1024 * 1024;
const boundedFailure = '<testsuites><testsuite name="browser-report" tests="1" failures="1"><testcase name="bounded-report"><failure message="Browser report exceeded its byte budget" /></testcase></testsuite></testsuites>';

export const redactDiagnostic = (value) => value
  .replace(/Bearer\s+[^\s<>"']+/gi, "Bearer [redacted]")
  .replace(/development:[^\s<>"'`]+/gi, "[development identity redacted]")
  .replace(/\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g, "[token redacted]");

export function sanitizeReport(report, destination) {
  // Read once through a verified handle. Only a separate, exclusively created
  // sanitized receipt is eligible for upload; the raw report is never published.
  const descriptor = openSync(report, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let content;
  let oversized;
  try {
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.nlink !== 1) throw new Error("Unsafe browser report file");
    const buffer = Buffer.alloc(MAX_REPORT_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const received = readSync(descriptor, buffer, length, buffer.length - length, length);
      if (received === 0) break;
      length += received;
    }
    const redacted = length > MAX_REPORT_BYTES ? "" : redactDiagnostic(buffer.subarray(0, length).toString("utf8"));
    oversized = length > MAX_REPORT_BYTES || Buffer.byteLength(redacted, "utf8") > MAX_REPORT_BYTES;
    content = oversized ? boundedFailure : redacted;
  } finally {
    closeSync(descriptor);
  }
  const output = openSync(destination, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeFileSync(output, content, "utf8");
    fsyncSync(output);
  } finally {
    closeSync(output);
  }
  return !oversized;
}
