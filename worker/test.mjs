// Cross-runtime check: Python signs (fixture from stdin), this JS verifier must agree.
import { verifyHuntsig } from "../src/huntsig/assets/worker.js";

const fx = JSON.parse(await new Promise((res) => { let d = ""; process.stdin.on("data", (c) => (d += c)); process.stdin.on("end", () => res(d)); }));
const mk = (url, method, headers) => new Request(url, { method, headers });
const opts = { now: fx.now, trustedAgents: [fx.agent], fetchDirectory: async () => fx.directory };

const results = [];
results.push(["signed request", await verifyHuntsig(mk(fx.url, fx.method, fx.headers), opts), true]);
results.push(["replay", await verifyHuntsig(mk(fx.url, fx.method, fx.headers), opts), false]);
results.push(["tampered query", await verifyHuntsig(mk(fx.url.replace("42", "43"), fx.method, fx.headers2), opts), false]);
results.push(["plain header", await verifyHuntsig(mk(fx.url, "GET", { "X-HackerOne-Research": "zwanski" }), opts), false]);
let fail = 0;
for (const [name, r, want] of results) {
  const pass = r.ok === want;
  if (!pass) fail++;
  console.log(`${pass ? "ok  " : "FAIL"} ${name}: ${r.reason}${r.ok ? ` (${r.platform}/${r.handle}, scope ${JSON.stringify(r.scope)})` : ""}`);
}
process.exit(fail ? 1 : 0);
