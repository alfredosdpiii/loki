import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const PROBES = {
  path: ["subdir/file.txt", "../secret.txt", ["/etc/passwd", "sub/\0x", "..\\secret.txt"]],
  float: [1.5, -1.0, [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]],
  proto: ["normalKey", "__proto__", ["constructor", "prototype"]],
  nonempty: ["hello", "", ["   ", "\0"]],
};

const VALIDATOR_WORDS = ["valid", "check", "safe", "allow", "traversal", "sanitize", "guard", "verify", "parse", "is"];
const SIDE_EFFECT_WORDS = ["write", "unlink", "rm", "delete", "exec", "spawn", "fetch", "connect", "send"];

function classifySink(name, body) {
  const lower = name.toLowerCase();
  if (!VALIDATOR_WORDS.some((w) => lower.includes(w))) return null;
  if (SIDE_EFFECT_WORDS.some((w) => lower.includes(w))) return null;
  if (lower.includes("path") || lower.includes("traversal") || lower.includes("file") || lower.includes("dir")) {
    return "path";
  }
  if (body.includes("NaN") || body.includes("Finite") || lower.includes("float") || lower.includes("rate") || lower.includes("amount") || lower.includes("score")) {
    return "float";
  }
  if (lower.includes("key") || lower.includes("prop") || lower.includes("proto") || body.includes("__proto__")) {
    return "proto";
  }
  return null;
}

function reprVal(v) {
  if (typeof v === "number") {
    if (Number.isNaN(v)) return "NaN";
    if (!Number.isFinite(v)) return v > 0 ? "Infinity" : "-Infinity";
    return String(v);
  }
  return JSON.stringify(v);
}

function invoke(fn, value) {
  try {
    const res = fn(value);
    if (res && typeof res.then === "function") {
      return ["ret", "1", "Promise"];
    }
    if (typeof res === "boolean") {
      return ["bool", res ? "1" : "0", String(res)];
    }
    return ["ret", res ? "1" : "0", String(res).slice(0, 80)];
  } catch (err) {
    const name = err && err.name ? String(err.name) : "Error";
    return ["raise", "0", name];
  }
}

async function run(filePath, nonce) {
  const src = fs.readFileSync(filePath, "utf8");
  const lines = src.split(/\r?\n/);
  const lineOf = new Map();
  const fnRe = /^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/;
  lines.forEach((line, idx) => {
    const m = fnRe.exec(line);
    if (m) lineOf.set(m[1], idx + 1);
  });

  const mod = await import(pathToFileURL(path.resolve(filePath)).href);
  for (const [name, val] of Object.entries(mod)) {
    if (typeof val !== "function" || val.length > 1) continue;
    const body = Function.prototype.toString.call(val);
    const kind = classifySink(name, body);
    if (!kind) continue;
    const [benign, control, hostiles] = PROBES[kind];
    const cases = [
      ["benign", benign],
      ["control", control],
      ...hostiles.map((h) => ["hostile", h]),
    ];
    const lineno = String(lineOf.get(name) || 1);
    for (const [label, input] of cases) {
      const [okind, truthy, detail] = invoke(val, input);
      process.stdout.write([nonce, name, lineno, label, reprVal(input), okind, truthy, detail].join("\t") + "\n");
    }
  }
}

if (process.argv.length >= 4) {
  run(process.argv[2], process.argv[3]).catch(() => process.exit(0));
}
