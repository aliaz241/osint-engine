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
        const prompt = `You are an OSINT photo analyst. Analyze this photo carefully. Read ALL visible text exactly (signs, shops, street names, brands, banners). LICENSE PLATES: first locate the plate rectangle itself. Iranian plates have a FIXED left-to-right order and must never be reversed for RTL: blue strip on the far LEFT, then exactly [2 digits][one Persian letter][3 digits], then the city box on the far RIGHT with 'ایران' above a 2-digit city code. Example: 12 ب 365 - 11. Read in that physical left-to-right order, return first2, letter, next3 and city_code separately; if partly unreadable mark ? for unknown characters, never guess digits. Identify distinctive elements: landmarks, towers, buildings, street furniture, curbs, road markings, driving side, architecture, vegetation, terrain, clothing, vehicles. Estimate where this photo was taken ONLY from visible evidence; never invent. Reply with ONLY valid JSON, no markdown: {"description_fa":"short Persian description","texts":["exact visible text lines"],"signs":["shop/street/brand names"],"elements":["distinctive elements"],"script":"main script/language","country_guess":"country or empty","city_guess":"city or empty","plates":[{"text":"DD L DDD - CC left to right","first2":"2 digits","letter":"one Persian letter","next3":"3 digits","country":"plate country","city_code":"2 digit city code in right box"}],"place_candidates":[{"name":"place name to search on map","reason":"evidence","confidence":0}],"confidence":0,"reasoning_fa":"Persian reasoning with evidence"}`;
        const neutral = `Describe this image for a geography quiz. List visible objects, buildings, towers, roads, terrain, vegetation, signs and any readable text. Guess the country/city only from visible clues. Reply with ONLY valid JSON, no markdown: {"description_fa":"short Persian description","texts":[],"signs":[],"elements":["visible elements"],"script":"","country_guess":"","city_guess":"","place_candidates":[{"name":"place","reason":"evidence","confidence":0}],"confidence":0,"reasoning_fa":"Persian reasoning"}`;
        const simple = `What is in this picture? List buildings, landscape, signs, text and distinctive objects. Answer in Persian, plain text.`;
        const imgMsg=(t)=>({messages:[{role:"user",content:[{type:"text",text:t},{type:"image_url",image_url:{url:image}}]}],max_tokens:700});
        const attempts=[
          ["@cf/qwen/qwen3.8-27b", imgMsg(prompt)],
          ["@cf/mistralai/mistral-small-3.1-24b-instruct", imgMsg(prompt)],
          ["@cf/moondream/moondream3.1-9B-A2B", imgMsg(neutral)],
          ["@cf/meta/llama-3.2-11b-vision-instruct", {messages:[{role:"user",content:neutral}],image,max_tokens:700}],
          ["@cf/qwen/qwen3.8-27b", imgMsg(neutral)],
          ["@cf/llava-hf/llava-1.5-7b-hf", {prompt:simple,image:[...Uint8Array.from(atob(image.split(",")[1]),c=>c.charCodeAt(0))],max_tokens:512}],
          ["@cf/unum/uform-gen2-qwen-500m", {prompt:simple,image:[...Uint8Array.from(atob(image.split(",")[1]),c=>c.charCodeAt(0))],max_tokens:512}],
        ];

        const qualityOk=(txt)=>{
          const t=String(txt||"").trim(); if(t.length<40) return false;
          const lines=t.split(/\n+/).map(x=>x.trim()).filter(Boolean);
          const counts={}; let maxRep=0;
          for(const l of lines){counts[l]=(counts[l]||0)+1; if(counts[l]>maxRep)maxRep=counts[l];}
          if(lines.length>8 && maxRep>Math.max(4,lines.length*0.25)) return false;
          const words=t.split(/\s+/); const wc={}; let mw=0;
          for(let i=0;i+3<words.length;i++){const g=words.slice(i,i+4).join(" "); wc[g]=(wc[g]||0)+1; if(wc[g]>mw)mw=wc[g];}
          if(mw>6) return false;
          return true;
        };
        let out=null; const errs=[];
        for(const [model,input] of attempts){
          try{
            let r=await env.AI.run(model,input);
            let txt=r&&(r.response||r.description||(r.choices&&r.choices[0]&&r.choices[0].message&&r.choices[0].message.content));
            if(txt&&qualityOk(txt)){out={response:String(txt),_model:model,_attempts:errs};break;}
            errs.push(model+": empty/low-quality");
          }catch(e){
            const msg=String(e&&e.message||e);
            if(/5016|agree/i.test(msg)){
              try{ await env.AI.run(model,{prompt:"agree"}); const r2=await env.AI.run(model,input);
                const t2=r2&&(r2.response||r2.description); if(t2&&qualityOk(t2)){out={response:String(t2),_model:model,_attempts:errs};break;} errs.push(model+": empty after agree");
              }catch(e2){errs.push(model+": "+String(e2&&e2.message||e2).slice(0,160));}
            } else errs.push(model+": "+msg.slice(0,160));
          }
        }
        const lastErr=errs.join(" | ");
        if (!out) return new Response(JSON.stringify({ error: lastErr || "vision failed" }), { status: 502, headers: { ...headers, "Content-Type": "application/json" } });
        return new Response(JSON.stringify(out), { headers: { ...headers, "Content-Type": "application/json" } });
      } catch (e) {
        return new Response(JSON.stringify({ error: String(e && e.message || e) }), { status: 502, headers: { ...headers, "Content-Type": "application/json" } });
      }
    }

    if (u.pathname === "/geoclip") {
      if (request.method !== "POST") return new Response("POST only", { status: 405, headers });
      try {
        const body = await request.json();
        const image = String(body.image || "");
        if (!image.startsWith("data:image/") || image.length > 4000000)
          return new Response(JSON.stringify({ error: "bad image" }), { status: 400, headers: { ...headers, "Content-Type": "application/json" } });
        const countries=["Iran","Iraq","Turkey","Afghanistan","Pakistan","Saudi Arabia","United Arab Emirates","Qatar","Kuwait","Syria","Lebanon","Israel","Jordan","Egypt","Russia","Ukraine","Germany","France","United Kingdom","United States","Canada","India","China","Japan","South Korea","Thailand","Indonesia","Malaysia","Italy","Spain","Netherlands","Sweden","Brazil","Mexico","Australia","South Africa","Nigeria","Kenya","Morocco","Algeria","Tunisia","Libya","Yemen","Oman","Bahrain","Azerbaijan","Armenia","Georgia","Kazakhstan","Uzbekistan","Turkmenistan","Tajikistan","Kyrgyzstan"];
        const scenes=["arid desert hills","green mountains","dense city street","coastal beach","snowy landscape","tropical vegetation","farmland plain","forest","industrial area","village houses","modern skyscrapers","old stone architecture","Persian Gulf architecture","Ottoman architecture","Soviet era buildings","American suburb"];
        const bytes=[...Uint8Array.from(atob(image.split(",")[1]),c=>c.charCodeAt(0))];
        const run=async(labels,prefix)=>{const r=await env.AI.run("@cf/openai/clip-vit-base-patch32",{image:bytes,text:labels.map(l=>prefix+l)});
          const arr=Array.isArray(r)?r:(r&&r.response)||[];
          return labels.map((l,i)=>({label:l,score:(arr[i]&&(arr[i].score??arr[i]))||0})).sort((a,b)=>b.score-a.score).slice(0,6);};
        const [country,scene]=await Promise.all([run(countries,"a photo taken in "),run(scenes,"a photo of ")]);
        return new Response(JSON.stringify({country,scene,model:"clip-vit-base-patch32 (StreetCLIP-style zero-shot)"}),{headers:{...headers,"Content-Type":"application/json"}});
      } catch(e){return new Response(JSON.stringify({error:String(e&&e.message||e)}),{status:502,headers:{...headers,"Content-Type":"application/json"}});}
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
