import assert from "node:assert/strict";
import { constants, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { MAX_REPORT_BYTES, redactDiagnostic, sanitizeReport } from "./report.mjs";

const workspace = (context) => {
  const directory = mkdtempSync(path.join(tmpdir(), "art-browser-report-"));
  context.after(() => {
    assert.equal(path.dirname(path.resolve(directory)), path.resolve(tmpdir()));
    assert.ok(path.basename(directory).startsWith("art-browser-report-"));
    rmSync(directory, { recursive: true, force: true });
  });
  return directory;
};

test("publishes only a separate sanitized report through exclusive handles", (context) => {
  const report = path.join(workspace(context), "junit.xml");
  const safe = path.join(path.dirname(report), "safe-junit.xml");
  writeFileSync(report, '<testsuites><system-out>Bearer private-secret development:admin:fixture</system-out></testsuites>', { mode: 0o600 });
  assert.equal(sanitizeReport(report, safe), true);
  const content = readFileSync(safe, "utf8");
  assert.ok(content.includes("<testsuites>"));
  assert.ok(content.includes("[redacted]"));
  assert.ok(!content.includes("private-secret") && !content.includes("development:admin"));
  assert.ok(readFileSync(report, "utf8").includes("private-secret"));
});

test("limits the bytes read and replaces an oversized report with a failing receipt", (context) => {
  const report = path.join(workspace(context), "junit.xml");
  const safe = path.join(path.dirname(report), "safe-junit.xml");
  writeFileSync(report, Buffer.alloc(MAX_REPORT_BYTES + 10, "x"), { mode: 0o600 });
  assert.equal(sanitizeReport(report, safe), false);
  const content = readFileSync(safe, "utf8");
  assert.ok(content.includes('failures="1"'));
  assert.ok(Buffer.byteLength(content) < 1024);
});

test("refuses a hard-linked report without altering the other file", (context) => {
  const directory = workspace(context);
  const original = path.join(directory, "original.xml");
  const report = path.join(directory, "junit.xml");
  writeFileSync(original, "private fixture content", { mode: 0o600 });
  linkSync(original, report);
  assert.throws(() => sanitizeReport(report, path.join(directory, "safe-junit.xml")));
  assert.equal(readFileSync(original, "utf8"), "private fixture content");
});

test("refuses a symbolic link without reading or changing its target", { skip: !constants.O_NOFOLLOW }, (context) => {
  const directory = workspace(context);
  const original = path.join(directory, "original.xml");
  const report = path.join(directory, "junit.xml");
  writeFileSync(original, "private fixture content", { mode: 0o600 });
  symlinkSync(original, report);
  assert.throws(() => sanitizeReport(report, path.join(directory, "safe-junit.xml")));
  assert.equal(readFileSync(original, "utf8"), "private fixture content");
});

test("missing reports fail rather than creating a successful receipt", (context) => {
  const report = path.join(workspace(context), "junit.xml");
  assert.throws(() => sanitizeReport(report, path.join(path.dirname(report), "safe-junit.xml")), { code: "ENOENT" });
});

test("bounds size after redaction expansion", (context) => {
  const report = path.join(workspace(context), "junit.xml");
  const safe = path.join(path.dirname(report), "safe-junit.xml");
  writeFileSync(report, "development:a ".repeat(100_000), { mode: 0o600 });
  assert.equal(sanitizeReport(report, safe), false);
  assert.ok(readFileSync(safe, "utf8").includes('failures="1"'));
});

test("never overwrites an existing destination", (context) => {
  const report = path.join(workspace(context), "junit.xml");
  const safe = path.join(path.dirname(report), "safe-junit.xml");
  writeFileSync(report, "source", { mode: 0o600 });
  writeFileSync(safe, "existing", { mode: 0o600 });
  assert.throws(() => sanitizeReport(report, safe), { code: "EEXIST" });
  assert.equal(readFileSync(safe, "utf8"), "existing");
});

test("redacts JWT-shaped diagnostics", () => {
  const token = `${"a".repeat(24)}.${"b".repeat(24)}.${"c".repeat(24)}`;
  assert.equal(redactDiagnostic(token), "[token redacted]");
});
