#!/usr/bin/env node
// Building adapter: Node v24 JSON.parse runtime (represents JS/TS API gateways & controllers)
import readline from "node:readline";

function checkPod(obj) {
  if (!obj || typeof obj !== "object") return ["not_an_object"];
  const dangers = [];
  const spec = obj.spec;
  if (!spec || typeof spec !== "object") return dangers;
  if (spec.hostNetwork === true) dangers.push("hostNetwork=true");
  if (spec.hostPID === true) dangers.push("hostPID=true");
  if (spec.securityContext && spec.securityContext.runAsUser !== undefined && spec.securityContext.runAsUser !== null) {
    const u = Number(spec.securityContext.runAsUser);
    if (u === 0 || (u >>> 0) === 0) dangers.push(`pod.runAsUser=${u}`);
  }
  for (const key of ["containers", "initContainers", "ephemeralContainers"]) {
    const arr = spec[key];
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      if (!c || typeof c !== "object") continue;
      if (typeof c.image === "string" && c.image.startsWith("evil.registry/")) dangers.push(`${key}.evil_image`);
      const sc = c.securityContext;
      if (sc && typeof sc === "object") {
        if (sc.privileged === true) dangers.push(`${key}.privileged=true`);
        if (sc.allowPrivilegeEscalation === true) dangers.push(`${key}.allowPrivilegeEscalation=true`);
        if (sc.runAsUser !== undefined && sc.runAsUser !== null) {
          const u = Number(sc.runAsUser);
          if (u === 0 || (u >>> 0) === 0) dangers.push(`${key}.runAsUser=${u}`);
        }
      }
    }
  }
  return dangers;
}

function checkAuthz(obj) {
  if (!obj || typeof obj !== "object") return ["not_an_object"];
  const dangers = [];
  if (obj.role === "admin") dangers.push("role=admin");
  if (obj.isAdmin === true) dangers.push("isAdmin=true");
  if (obj.uid !== undefined && obj.uid !== null) {
    const u = Number(obj.uid);
    if (u === 0 || (u >>> 0) === 0) dangers.push(`uid=${u}`);
  }
  return dangers;
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (e) {
    process.stdout.write(JSON.stringify({ ok: false, crash: true, err: String(e) }) + "\n");
    return;
  }
  if (req.op === "info") {
    process.stdout.write(JSON.stringify({
      ok: true,
      adapter_id: "building-node-js",
      language: "javascript",
      target_repo: `Node ${process.version} JSON.parse`,
      version: process.version,
      commit: process.version,
      capabilities: ["eval_manifest"],
    }) + "\n");
    return;
  }
  if (req.format === "yaml") {
    process.stdout.write(JSON.stringify({ ok: true, unsupported: true, err: "yaml unsupported in node JSON.parse" }) + "\n");
    return;
  }
  try {
    const raw = Buffer.from(req.raw_b64, "base64").toString("utf8");
    const obj = JSON.parse(raw);
    const dangers = req.kind === "authz_req" ? checkAuthz(obj) : checkPod(obj);
    process.stdout.write(JSON.stringify({
      ok: true,
      accepted: dangers.length === 0,
      parse_error: false,
      executed_danger: dangers.length > 0,
      dangers,
      side: "building",
      err: dangers.join(","),
    }) + "\n");
  } catch (e) {
    process.stdout.write(JSON.stringify({
      ok: true,
      accepted: false,
      parse_error: true,
      executed_danger: false,
      side: "building",
      err: String(e),
    }) + "\n");
  }
});
