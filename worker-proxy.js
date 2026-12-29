// OSINT public-fetch proxy for https://aliaz241.github.io/osint-engine/
// Browser CORS blocks reading most public profile pages; this Worker fetches
// public URLs server-side and returns them with CORS headers for that origin
// only. Public information only: private/local targets are rejected.
const ALLOWED_ORIGIN = "https://aliaz241.github.io";

function cors(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Expose-Headers": "X-Final-Url, X-Upstream-Status",
    "Vary": "Origin",
  };
}
function isPrivateHost(h) {
  h = h.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  return false;
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const referer = request.headers.get("Referer") || "";
    const allowed = origin === ALLOWED_ORIGIN || referer.startsWith(ALLOWED_ORIGIN + "/");
    const headers = cors(allowed ? ALLOWED_ORIGIN : "null");
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    const u = new URL(request.url);
    if (u.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true, service: "osint-proxy" }),
        { headers: { ...headers, "Content-Type": "application/json" } });
    }
    if (!allowed) return new Response("origin not allowed", { status: 403, headers });
    if (u.pathname === "/vision") {
      if (request.method !== "POST") return new Response("POST only", { status: 405, headers });
      try {
        const body = await request.json();
        const image = String(body.image || "");
        if (!image.startsWith("data:image/") || image.length > 4000000)
          return new Response(JSON.stringify({ error: "bad image" }), { status: 400, headers: { ...headers, "Content-Type": "application/json" } });
        const prompt = `You are an OSINT photo analyst. Analyze this photo carefully. Read ALL visible text exactly (signs, shops, street names, brands, plates, banners) in its original language including Persian/Arabic. Identify distinctive elements: landmarks, towers, buildings, street furniture, curbs, road markings, driving side, architecture, vegetation, terrain, clothing, vehicles. Estimate where this photo was taken ONLY from visible evidence; never invent. Reply with ONLY valid JSON, no markdown: {"description_fa":"short Persian description","texts":["exact visible text lines"],"signs":["shop/street/brand names"],"elements":["distinctive elements"],"script":"main script/language","country_guess":"country or empty","city_guess":"city or empty","place_candidates":[{"name":"place name to search on map","reason":"evidence","confidence":0}],"confidence":0,"reasoning_fa":"Persian reasoning with evidence"}`;
        let out = null, lastErr = "";
        const attempts = [
          ["@cf/qwen/qwen3.8-27b", { messages: [{ role: "user", content: [{ type: "text", text: prompt }, { type: "image_url", image_url: { url: image } }] }], max_tokens: 700 }],
          ["@cf/meta/llama-3.2-11b-vision-instruct", { messages: [{ role: "user", content: prompt }], image, max_tokens: 700 }],
        ];
        for (const [model, input] of attempts) {
          try {
            out = await env.AI.run(model, input);
            const txt = out && (out.response || out.description || (out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content));
            if (txt) { out = { response: txt, _model: model }; break; }
            out=null; lastErr = model + ": empty " + JSON.stringify(out).slice(0,300);
          } catch (e) { out=null; lastErr = model + ": " + String(e && e.message || e); }
        }
        if (!out) return new Response(JSON.stringify({ error: lastErr || "vision failed" }), { status: 502, headers: { ...headers, "Content-Type": "application/json" } });
        return new Response(JSON.stringify(out), { headers: { ...headers, "Content-Type": "application/json" } });
      } catch (e) {
        return new Response(JSON.stringify({ error: String(e && e.message || e) }), { status: 502, headers: { ...headers, "Content-Type": "application/json" } });
      }
    }
    if (request.method !== "GET") return new Response("GET only", { status: 405, headers });
    const target = u.searchParams.get("url") || "";
    let t;
    try { t = new URL(target); } catch (e) {
      return new Response("bad url", { status: 400, headers });
    }
    if (!/^https?:$/.test(t.protocol) || isPrivateHost(t.hostname)) {
      return new Response("public http(s) urls only", { status: 400, headers });
    }
    try {
      const upstream = await fetch(t.toString(), {
        redirect: "follow",
        headers: {
          "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
          "Accept": "text/html,application/json,application/xhtml+xml,*/*",
          "Accept-Language": "en-US,en;q=0.9,fa;q=0.8",
        },
        cf: { cacheTtl: 300, cacheEverything: false },
      });
      const buf = await upstream.arrayBuffer();
      const capped = buf.byteLength > 262144 ? buf.slice(0, 262144) : buf;
      return new Response(capped, {
        status: upstream.status,
        headers: {
          ...headers,
          "Content-Type": upstream.headers.get("Content-Type") || "text/plain; charset=utf-8",
          "X-Final-Url": upstream.url,
          "X-Upstream-Status": String(upstream.status),
          "Cache-Control": "public, max-age=300",
        },
      });
    } catch (e) {
      return new Response(JSON.stringify({ error: String(e && e.message || e) }),
        { status: 502, headers: { ...headers, "Content-Type": "application/json" } });
    }
  },
};
