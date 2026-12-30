// huntsig verifier for Cloudflare Workers (and any runtime with WebCrypto Ed25519).
//
// Put it in front of your origin. Verified researcher requests reach the origin
// with `Huntsig-Verified: <platform>/<handle>`; everything else is forwarded
// with that header removed, so your WAF rules can trust it. Set TRUSTED_AGENTS
// to a comma-separated list of researcher origins you accept.

const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
const REQUIRED = ["@method", "@authority", "@path", "@query", "signature-agent", "researcher-identity"];
const MAX_SKEW = 30;
const MAX_TTL = 300;
const dirCache = new Map();
const seenNonces = new Map();

// --- minimal RFC 8941 parsing for the fields huntsig uses -------------------
function parseBare(s, i) {
  const c = s[i];
  if (c === '"') {
    let out = "";
    for (i++; i < s.length; i++) {
      if (s[i] === "\\") { out += s[++i]; continue; }
      if (s[i] === '"') return [out, i + 1];
      out += s[i];
    }
    throw new Error("unterminated string");
  }
  if (c === ":") {
    const end = s.indexOf(":", i + 1);
    if (end < 0) throw new Error("bad byte sequence");
    return [Uint8Array.from(atob(s.slice(i + 1, end)), (ch) => ch.charCodeAt(0)), end + 1];
  }
  const m = /^-?\d{1,15}/.exec(s.slice(i));
  if (m) return [Number(m[0]), i + m[0].length];
  const t = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*/.exec(s.slice(i));
  if (!t) throw new Error(`unexpected character at ${i}`);
  return [t[0], i + t[0].length];
}

function parseParams(s, i) {
  const params = {};
  const order = [];
  while (s[i] === ";") {
    i++;
    while (s[i] === " ") i++;
    const k = /^[a-z*][a-z0-9_\-.*]*/.exec(s.slice(i));
    if (!k) throw new Error("bad parameter key");
    i += k[0].length;
    let v = true;
    if (s[i] === "=") [v, i] = parseBare(s, i + 1);
    params[k[0]] = v;
    order.push(k[0]);
  }
  return [params, order, i];
}

export function parseDict(s) {
  s = (s || "").trim();
  const out = {};
  let i = 0;
  while (i < s.length) {
    const k = /^[a-z*][a-z0-9_\-.*]*/.exec(s.slice(i));
    if (!k) throw new Error("bad key");
    i += k[0].length;
    let value = true;
    let raw = "";
    if (s[i] === "=") {
      i++;
      const start = i;
      if (s[i] === "(") {
        value = [];
        i++;
        for (;;) {
          while (s[i] === " ") i++;
          if (s[i] === ")") { i++; break; }
          let v;
          [v, i] = parseBare(s, i);
          value.push(v);
        }
      } else {
        [value, i] = parseBare(s, i);
      }
      const [params, order, j] = parseParams(s, i);
      raw = s.slice(start, j);
      out[k[0]] = { value, params, order, raw };
      i = j;
    } else {
      const [params, order, j] = parseParams(s, i);
      out[k[0]] = { value, params, order, raw };
      i = j;
    }
    while (s[i] === " " || s[i] === "\t") i++;
    if (i < s.length) {
      if (s[i] !== ",") throw new Error("expected comma");
      i++;
      while (s[i] === " " || s[i] === "\t") i++;
    }
  }
  return out;
}

const serBare = (v) =>
  typeof v === "number" ? String(v) : `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

function serParams(member) {
  return member.order.map((k) => (member.params[k] === true ? `;${k}` : `;${k}=${serBare(member.params[k])}`)).join("");
}

// --- signature base ----------------------------------------------------------
function componentValue(req, url, name) {
  switch (name) {
    case "@method": return req.method.toUpperCase();
    case "@authority": {
      const def = url.protocol === "https:" ? "443" : "80";
      return url.hostname.toLowerCase() + (url.port && url.port !== def ? `:${url.port}` : "");
    }
    case "@path": return url.pathname || "/";
    case "@query": return url.search || "?";
    default: {
      if (name.startsWith("@")) throw new Error(`unsupported component ${name}`);
      const v = req.headers.get(name);
      if (v === null) throw new Error(`missing ${name}`);
      return v.trim();
    }
  }
}

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function thumbprint(jwk) {
  const canon = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon)));
}

function agentOrigin(value) {
  const u = new URL(value);
  if (u.protocol !== "https:" || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash || u.username) {
    throw new Error("agent must be an https origin");
  }
  return u.origin;
}

async function defaultFetchDirectory(agent) {
  const r = await fetch(agent + DIRECTORY_PATH, { redirect: "error" });
  if (!r.ok) throw new Error(`directory returned ${r.status}`);
  const text = await r.text();
  if (text.length > 65536) throw new Error("directory too large");
  return JSON.parse(text);
}

export async function verifyHuntsig(req, opts = {}) {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const fetchDirectory = opts.fetchDirectory ?? defaultFetchDirectory;
  try {
    const siRaw = req.headers.get("signature-input");
    const sigRaw = req.headers.get("signature");
    if (!siRaw || !sigRaw) return { ok: false, reason: "unsigned" };
    const inputs = parseDict(siRaw);
    const sigs = parseDict(sigRaw);
    const label = Object.keys(inputs).find((k) => inputs[k].params.tag === "huntsig");
    if (!label) return { ok: false, reason: "no huntsig signature" };
    const input = inputs[label];
    const sig = sigs[label] && sigs[label].value;
    if (!(sig instanceof Uint8Array)) return { ok: false, reason: "signature missing for label" };
    const comps = input.value;
    const missing = REQUIRED.filter((c) => !comps.includes(c));
    if (missing.length) return { ok: false, reason: `signature does not cover ${missing.join(", ")}` };
    if (req.headers.get("huntsig-scope") !== null && !comps.includes("huntsig-scope")) {
      return { ok: false, reason: "scope header present but not signed" };
    }
    const p = input.params;
    if (p.alg !== "ed25519") return { ok: false, reason: "alg must be ed25519" };
    if (typeof p.created !== "number" || typeof p.expires !== "number" || typeof p.keyid !== "string" || typeof p.nonce !== "string") {
      return { ok: false, reason: "created, expires, keyid and nonce are required" };
    }
    if (p.created > now + MAX_SKEW) return { ok: false, reason: "created in the future" };
    if (p.expires <= now) return { ok: false, reason: "expired" };
    if (p.expires - p.created > MAX_TTL) return { ok: false, reason: "validity window too long" };

    const [agentRaw] = parseBare(req.headers.get("signature-agent") || "", 0);
    const agent = agentOrigin(agentRaw);
    if (opts.trustedAgents && !opts.trustedAgents.includes(agent)) return { ok: false, reason: "signature agent not trusted", agent };

    let dir = dirCache.get(agent);
    if (!dir || dir.until <= now) {
      dir = { until: now + 300, data: await fetchDirectory(agent) };
      dirCache.set(agent, dir);
    }
    let jwk = null;
    for (const k of dir.data.keys || []) {
      if (k && k.kty === "OKP" && k.crv === "Ed25519" && (await thumbprint(k)) === p.keyid) { jwk = k; break; }
    }
    if (!jwk) return { ok: false, reason: "keyid not in the agent's directory", agent };

    const url = new URL(req.url);
    const lines = comps.map((c) => `"${c}": ${componentValue(req, url, c)}`);
    lines.push(`"@signature-params": (${comps.map(serBare).join(" ")})${serParams(input)}`);
    const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
    const good = await crypto.subtle.verify({ name: "Ed25519" }, key, sig, new TextEncoder().encode(lines.join("\n")));
    if (!good) return { ok: false, reason: "bad signature", agent };

    const ident = parseDict(req.headers.get("researcher-identity") || "");
    const platform = String(ident.platform.value).toLowerCase();
    const handle = String(ident.handle.value);
    const listed = ((dir.data.huntsig || {}).identities || []).some(
      (c) => String(c.platform).toLowerCase() === platform && c.handle === handle,
    );
    if (!listed) return { ok: false, reason: "identity not listed in the agent's directory", agent };

    const nonceKey = `${p.keyid}:${p.nonce}`;
    if ((seenNonces.get(nonceKey) ?? 0) > now) return { ok: false, reason: "replayed nonce", agent };
    seenNonces.set(nonceKey, p.expires);
    if (seenNonces.size > 50000) for (const [k, t] of seenNonces) if (t <= now) seenNonces.delete(k);

    const scope = {};
    const sc = req.headers.get("huntsig-scope");
    if (sc !== null) for (const [k, v] of Object.entries(parseDict(sc))) scope[k] = String(v.value);
    return { ok: true, reason: "verified", platform, handle, agent, scope };
  } catch (e) {
    return { ok: false, reason: `malformed: ${e.message}` };
  }
}

export default {
  async fetch(request, env) {
    const trusted = (env.TRUSTED_AGENTS || "").split(",").map((s) => s.trim()).filter(Boolean);
    const result = await verifyHuntsig(request, { trustedAgents: trusted.length ? trusted : undefined });
    const headers = new Headers(request.headers);
    headers.delete("huntsig-verified");
    if (result.ok) headers.set("Huntsig-Verified", `${result.platform}/${result.handle}`);
    return fetch(new Request(request, { headers }));
  },
};
