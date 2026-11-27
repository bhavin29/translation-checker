// Translation Checker — Cloudflare Worker
// Serves the web page (public/), the /api/* endpoints, and a queue consumer
// that sends each book page to Claude (Anthropic API) and stores the findings in D1.

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
const bad = (msg, status = 400) => json({ error: msg }, status);
const now = () => Date.now();

/* ------------------------------------------------------------------ */
/* Login: Cloudflare Access puts a signed token on every request.      */
/* ------------------------------------------------------------------ */
let certCache = { at: 0, keys: null };
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function accessKeys(env) {
  if (certCache.keys && now() - certCache.at < 3600_000) return certCache.keys;
  const r = await fetch(env.ACCESS_TEAM_DOMAIN.replace(/\/$/, "") + "/cdn-cgi/access/certs");
  if (!r.ok) throw new Error("Could not load Access certificates");
  const { keys } = await r.json();
  certCache = { at: now(), keys };
  return keys;
}
async function getUser(req, env) {
  if (env.DEV_NO_LOGIN === "true") {
    return { email: req.headers.get("x-dev-user") || "dev@example.com" };
  }
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return null;
  const token = req.headers.get("cf-access-jwt-assertion");
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
    const keys = await accessKeys(env);
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
    if (!ok) return null;
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(env.ACCESS_AUD)) return null;
    if (payload.exp && payload.exp * 1000 < now()) return null;
    return { email: String(payload.email || payload.common_name || "unknown") };
  } catch (e) {
    return null;
  }
}

/* ------------------------------------------------------------------ */
/* Google Drive                                                        */
/* Files shared as "Anyone with the link" work with no setup.          */
/* Private files work when a Google service account is configured and  */
/* the file (or its folder) is shared with that account's email.       */
/* ------------------------------------------------------------------ */
function driveFileId(link) {
  const s = String(link || "").trim();
  const m = s.match(/\/d\/([A-Za-z0-9_-]{15,})/) || s.match(/[?&]id=([A-Za-z0-9_-]{15,})/);
  if (m) return m[1];
  if (/^[A-Za-z0-9_-]{20,}$/.test(s)) return s;
  return null;
}
function serviceAccount(env) {
  if (!env.GOOGLE_SERVICE_ACCOUNT_JSON) return null;
  try { return JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON); } catch (e) { return null; }
}
let gTokenCache = { token: null, exp: 0 };
function b64url(bytes) {
  let s = ""; const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function googleToken(sa) {
  if (gTokenCache.token && gTokenCache.exp > now() + 60_000) return gTokenCache.token;
  const iat = Math.floor(now() / 1000);
  const enc = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/drive.readonly", aud: "https://oauth2.googleapis.com/token", iat, exp: iat + 3600 });
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + unsigned + "." + b64url(sig),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) throw new Error("Google sign-in for the service account failed.");
  gTokenCache = { token: d.access_token, exp: now() + (d.expires_in || 3600) * 1000 };
  return d.access_token;
}
function passThrough(r, name) {
  const h = new Headers({ "content-type": "application/octet-stream", "cache-control": "no-store" });
  if (name) h.set("x-file-name", encodeURIComponent(name));
  return new Response(r.body, { status: 200, headers: h });
}
function nameFromDisposition(cd) {
  if (!cd) return "";
  const star = cd.match(/filename\*=UTF-8''([^;]+)/i);
  if (star) { try { return decodeURIComponent(star[1]); } catch (e) {} }
  const plain = cd.match(/filename="?([^";]+)"?/i);
  return plain ? plain[1] : "";
}
async function driveFetch(env, link) {
  const id = driveFileId(link);
  if (!id) return bad("That doesn't look like a Google Drive or Google Docs link.");
  const isDoc = /docs\.google\.com\/document\//.test(String(link));
  const sa = serviceAccount(env);
  // 1. Service account (private files shared with it)
  if (sa) {
    try {
      const tok = await googleToken(sa);
      const auth = { authorization: "Bearer " + tok };
      const meta = await fetch(`https://www.googleapis.com/drive/v3/files/${id}?fields=mimeType,name&supportsAllDrives=true`, { headers: auth });
      if (meta.ok) {
        const m = await meta.json();
        const url = m.mimeType === "application/vnd.google-apps.document"
          ? `https://www.googleapis.com/drive/v3/files/${id}/export?mimeType=text/plain`
          : `https://www.googleapis.com/drive/v3/files/${id}?alt=media&supportsAllDrives=true`;
        const r = await fetch(url, { headers: auth });
        if (r.ok) return passThrough(r, m.name);
      }
    } catch (e) { /* fall through to the public link */ }
  }
  // 2. Google Doc shared by link: export as plain text
  if (isDoc) {
    const r = await fetch(`https://docs.google.com/document/d/${id}/export?format=txt`, { redirect: "follow" });
    if (r.ok && /text\/plain/i.test(r.headers.get("content-type") || "")) return passThrough(r, nameFromDisposition(r.headers.get("content-disposition")));
  }
  // 3. Any file shared by link (PDF, .docx, .txt)
  const r = await fetch(`https://drive.usercontent.google.com/download?id=${id}&export=download&confirm=t`, { redirect: "follow" });
  if (r.ok && !/text\/html/i.test(r.headers.get("content-type") || "")) return passThrough(r, nameFromDisposition(r.headers.get("content-disposition")));
  const who = sa ? ` or share it with ${sa.client_email}` : "";
  return bad(`Can't open this Drive file. In Google Drive choose Share → General access → "Anyone with the link" (Viewer)${who}, then try again.`, 403);
}

/* ------------------------------------------------------------------ */
/* HTTP API                                                            */
/* ------------------------------------------------------------------ */
function newId() {
  return "j" + now().toString(36) + Math.random().toString(36).slice(2, 7);
}
const str = (v, max = 2000) => (v == null ? "" : String(v)).slice(0, max);
const int = (v, d = 0) => (Number.isFinite(+v) ? Math.trunc(+v) : d);

async function recompute(env, jobId) {
  await env.DB.prepare(
    `UPDATE jobs SET
       pages_done   = (SELECT COUNT(*) FROM pages WHERE job_id = ?1 AND status = 'done'),
       pages_failed = (SELECT COUNT(*) FROM pages WHERE job_id = ?1 AND status = 'error'),
       serious = (SELECT COUNT(*) FROM issues WHERE job_id = ?1 AND severity = 'serious'),
       minor   = (SELECT COUNT(*) FROM issues WHERE job_id = ?1 AND severity = 'minor'),
       chk     = (SELECT COUNT(*) FROM issues WHERE job_id = ?1 AND severity = 'check'),
       state = CASE
         WHEN state IN ('stopped','uploading') THEN state
         WHEN (SELECT COUNT(*) FROM pages WHERE job_id = ?1 AND status IN ('pending','queued')) = 0 THEN 'done'
         ELSE 'running' END,
       updated_at = ?2
     WHERE id = ?1`
  ).bind(jobId, now()).run();
}

async function enqueue(env, jobId, pdfPages) {
  // sendBatch takes at most 100 messages
  for (let i = 0; i < pdfPages.length; i += 100) {
    await env.PAGE_QUEUE.sendBatch(pdfPages.slice(i, i + 100).map((p) => ({ body: { jobId, pdfPage: p } })));
  }
}

async function handleApi(req, env, url, user) {
  const method = req.method;
  const path = url.pathname.replace(/\/+$/, "");
  const seg = path.split("/").slice(2); // after /api
  const DB = env.DB;

  if (path === "/api/me" && method === "GET") {
    const sa = serviceAccount(env);
    return json({ email: user.email, model: env.MODEL || "claude-opus-5-5", driveShareWith: sa ? sa.client_email : null });
  }

  // download a file from Google Drive for the browser (PDF, .docx, Google Doc as text)
  if (path === "/api/drive" && method === "GET") {
    return driveFetch(env, url.searchParams.get("link"));
  }

  // team rules
  if (path === "/api/rules") {
    if (method === "GET") {
      const r = await DB.prepare("SELECT value, updated_by, updated_at FROM settings WHERE key = 'rules'").first();
      return json(r || { value: "", updated_by: null, updated_at: null });
    }
    if (method === "PUT") {
      const body = await req.json().catch(() => ({}));
      await DB.prepare("INSERT INTO settings (key, value, updated_by, updated_at) VALUES ('rules', ?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = ?1, updated_by = ?2, updated_at = ?3")
        .bind(str(body.value, 20000), user.email, now()).run();
      return json({ ok: true });
    }
  }

  // list / create jobs
  if (path === "/api/jobs") {
    if (method === "GET") {
      const { results } = await DB.prepare("SELECT * FROM jobs ORDER BY created_at DESC LIMIT 300").all();
      return json({ jobs: results });
    }
    if (method === "POST") {
      const b = await req.json().catch(() => null);
      if (!b || !b.title || !Array.isArray(b.pages) || !b.pages.length) return bad("Missing title or pages.");
      if (b.pages.length > 600) return bad("Too many pages in one check. Split the book into parts of up to 600 pages.");
      const id = newId();
      const t = now();
      const stmts = [
        DB.prepare(`INSERT INTO jobs (id, title, translator, src_lang, tgt_lang, pdf_name, trans_name, pdf_link, trans_link, pdf_from, pdf_to, book_start, notes, align_mode, state, review, pages_total, created_by, created_at, updated_at)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?16, ?17, ?8, ?9, ?10, ?11, ?12, 'uploading', 'To review', ?13, ?14, ?15, ?15)`)
          .bind(id, str(b.title, 200), str(b.translator, 120), str(b.srcLang, 40), str(b.tgtLang, 40), str(b.pdfName, 200), str(b.transName, 200),
                int(b.pdfFrom), int(b.pdfTo), int(b.bookStart, 1), str(b.notes, 4000), str(b.alignMode, 20), b.pages.length, user.email, t,
                str(b.pdfLink, 500), str(b.transLink, 500)),
      ];
      for (const p of b.pages) {
        stmts.push(DB.prepare(`INSERT INTO pages (job_id, pdf_page, book_page, text, before_text, after_text, approx, marker_got, marker_expected, status)
                               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending')`)
          .bind(id, int(p.pdfPage), int(p.bookPage), str(p.text, 40000), str(p.before, 1000), str(p.after, 1000), p.approx ? 1 : 0,
                p.markerGot == null ? null : int(p.markerGot), p.markerExpected == null ? null : int(p.markerExpected)));
      }
      for (let i = 0; i < stmts.length; i += 50) await DB.batch(stmts.slice(i, i + 50));
      return json({ id });
    }
  }

  if (seg[0] === "jobs" && seg[1]) {
    const jobId = seg[1];
    const job = await DB.prepare("SELECT * FROM jobs WHERE id = ?").bind(jobId).first();
    if (!job) return bad("This check doesn't exist any more.", 404);

    // one job with pages and issues
    if (seg.length === 2 && method === "GET") {
      const pages = (await DB.prepare("SELECT pdf_page, book_page, status, error, skip, approx, checked_at FROM pages WHERE job_id = ? ORDER BY pdf_page").bind(jobId).all()).results;
      const issues = (await DB.prepare("SELECT * FROM issues WHERE job_id = ? ORDER BY pdf_page, id").bind(jobId).all()).results;
      return json({ job, pages, issues });
    }
    if (seg.length === 2 && method === "PATCH") {
      const b = await req.json().catch(() => ({}));
      const reviews = ["To review", "Fixing", "Fixed", "Approved"];
      if (b.review && reviews.includes(b.review)) {
        await DB.prepare("UPDATE jobs SET review = ?, updated_at = ? WHERE id = ?").bind(b.review, now(), jobId).run();
      }
      if (b.translator != null) {
        await DB.prepare("UPDATE jobs SET translator = ?, updated_at = ? WHERE id = ?").bind(str(b.translator, 120), now(), jobId).run();
      }
      return json({ ok: true });
    }
    if (seg.length === 2 && method === "DELETE") {
      await DB.batch([
        DB.prepare("DELETE FROM issues WHERE job_id = ?").bind(jobId),
        DB.prepare("DELETE FROM images WHERE job_id = ?").bind(jobId),
        DB.prepare("DELETE FROM pages WHERE job_id = ?").bind(jobId),
        DB.prepare("DELETE FROM jobs WHERE id = ?").bind(jobId),
      ]);
      return json({ ok: true });
    }

    // upload one page's images: PUT /api/jobs/:id/pages/:pdfPage/images  {top, bottom} base64 JPEG
    if (seg[2] === "pages" && seg[4] === "images" && method === "PUT") {
      const pdfPage = int(seg[3]);
      const b = await req.json().catch(() => null);
      if (!b || typeof b.top !== "string" || typeof b.bottom !== "string") return bad("Missing page images.");
      if (b.top.length > 1_800_000 || b.bottom.length > 1_800_000) return bad("Page image too large.");
      const page = await DB.prepare("SELECT pdf_page FROM pages WHERE job_id = ? AND pdf_page = ?").bind(jobId, pdfPage).first();
      if (!page) return bad("Unknown page.", 404);
      await DB.batch([
        DB.prepare("INSERT OR REPLACE INTO images (job_id, pdf_page, part, data) VALUES (?, ?, 'top', ?)").bind(jobId, pdfPage, b.top),
        DB.prepare("INSERT OR REPLACE INTO images (job_id, pdf_page, part, data) VALUES (?, ?, 'bottom', ?)").bind(jobId, pdfPage, b.bottom),
      ]);
      return json({ ok: true });
    }

    // start / continue: queue every page that isn't done and has images
    if ((seg[2] === "start" || seg[2] === "retry") && method === "POST") {
      const rows = (await DB.prepare(
        `SELECT p.pdf_page FROM pages p
         WHERE p.job_id = ? AND p.status IN ('pending','error','queued')
           AND EXISTS (SELECT 1 FROM images i WHERE i.job_id = p.job_id AND i.pdf_page = p.pdf_page AND i.part = 'top')`
      ).bind(jobId).all()).results;
      const missing = (await DB.prepare(
        `SELECT COUNT(*) AS n FROM pages p WHERE p.job_id = ? AND p.status <> 'done'
           AND NOT EXISTS (SELECT 1 FROM images i WHERE i.job_id = p.job_id AND i.pdf_page = p.pdf_page AND i.part = 'top')`
      ).bind(jobId).first()).n;
      const list = rows.map((r) => r.pdf_page);
      if (list.length) {
        await DB.prepare(`UPDATE pages SET status = 'queued', error = NULL WHERE job_id = ? AND status IN ('pending','error','queued')
                            AND pdf_page IN (SELECT pdf_page FROM images WHERE job_id = ? AND part = 'top')`).bind(jobId, jobId).run();
        await DB.prepare("UPDATE jobs SET state = 'running', updated_at = ? WHERE id = ?").bind(now(), jobId).run();
        await enqueue(env, jobId, list);
      }
      await recompute(env, jobId);
      return json({ queued: list.length, missingImages: missing });
    }
    if (seg[2] === "stop" && method === "POST") {
      await DB.prepare("UPDATE jobs SET state = 'stopped', updated_at = ? WHERE id = ?").bind(now(), jobId).run();
      await DB.prepare("UPDATE pages SET status = 'pending' WHERE job_id = ? AND status = 'queued'").bind(jobId).run();
      return json({ ok: true });
    }

    // CSV download
    if (seg[2] === "csv" && method === "GET") {
      const issues = (await DB.prepare("SELECT * FROM issues WHERE job_id = ? ORDER BY pdf_page, id").bind(jobId).all()).results;
      const sev = { serious: "Serious", minor: "Minor", check: "To confirm" };
      const rows = [["Printed page", "PDF page", "Severity", "Type", "Original", "Current translation", "Suggested", "Why", "Fixed"]];
      for (const i of issues) rows.push([i.book_page, i.pdf_page, sev[i.severity] || i.severity, i.type, i.source, i.current, i.suggested, i.note, i.fixed ? "Yes" : ""]);
      const csv = "﻿" + rows.map((r) => r.map((v) => '"' + String(v ?? "").replace(/"/g, '""') + '"').join(",")).join("\r\n");
      const name = (job.title || "check").replace(/[^\p{L}\p{N} _.-]+/gu, "").trim().slice(0, 80) || "check";
      return new Response(csv, {
        headers: {
          "content-type": "text/csv; charset=utf-8",
          "content-disposition": `attachment; filename="corrections.csv"; filename*=UTF-8''${encodeURIComponent(name + " - corrections.csv")}`,
        },
      });
    }
  }

  // mark an issue fixed / not fixed
  if (seg[0] === "issues" && seg[1] && method === "PATCH") {
    const b = await req.json().catch(() => ({}));
    const fixed = b.fixed ? 1 : 0;
    await env.DB.prepare("UPDATE issues SET fixed = ?, fixed_by = ?, fixed_at = ? WHERE id = ?")
      .bind(fixed, fixed ? user.email : null, fixed ? now() : null, int(seg[1])).run();
    return json({ ok: true });
  }

  return bad("Not found.", 404);
}

/* ------------------------------------------------------------------ */
/* Checking one page with Claude                                       */
/* ------------------------------------------------------------------ */
function buildPrompt(job, page, rules) {
  const src = job.src_lang, tgt = job.tgt_lang, n = page.book_page;
  return [
    `You are a senior ${tgt} editor checking a translation from ${src}.`,
    `The two images show ONE printed page of the original ${src} book (printed page number ${n}). Image 1 is the top part of the page, image 2 the bottom part; they overlap a little. Read the page carefully, including any footnotes at the bottom.`,
    `Below is the part of the ${tgt} translation that matches this page${page.approx ? " (the match is approximate: it may include text from the pages before and after; only review the part that corresponds to this page)" : ""}.`,
    ``,
    `Compare the translation with the original sentence by sentence and report every place where the translation:`,
    `- changes the meaning (wrong sense, negation flipped, speaker or person swapped, wrong tense, statement turned into its opposite);`,
    `- misreads a word as a similar-looking word;`,
    `- gets a number, year, date, amount or calendar wrong (keep the source's calendar; e.g. Gujarati "આ.સં." is Ashadhi Samvat — never change the century);`,
    `- misspells or changes a name of a person or place;`,
    `- gets a scripture/verse reference or footnote number wrong;`,
    `- leaves out a phrase, sentence, footnote, verse or Sanskrit quotation that is on this page;`,
    `- adds something that is not in the original.`,
    `Also report minor problems: wording too literal to be clear, source-language words left untranslated, small grammar slips. Do not report pure style preferences.`,
    rules ? `\nTeam rules (follow these; report breaches as minor unless they change meaning):\n${rules}` : ``,
    job.notes ? `\nNotes for this book:\n${job.notes}` : ``,
    ``,
    `Reply with ONLY a JSON object, no other text:`,
    `{"skip": false, "issues": [{"severity": "serious" | "minor" | "check", "type": "meaning" | "misread" | "number" | "name" | "reference" | "omission" | "addition" | "footnote" | "wording", "source": "the exact original words, in ${src} script", "current": "the exact words as they now stand in the translation (empty if missing)", "suggested": "the corrected ${tgt} text", "note": "one short line in English saying what is wrong"}]}`,
    `Use "serious" for anything that changes meaning or facts or omits content, "minor" for wording, and "check" when you are not sure and an editor should look. Quote "current" exactly so the translator can find it with search. If the page has no running text to compare (cover, blank, picture, title only), reply {"skip": true, "issues": []}. If the whole page is missing from the translation, report one serious omission.`,
    ``,
    page.before_text ? `END OF THE PREVIOUS PAGE'S TRANSLATION (context only, do not review):\n<<<\n${page.before_text}\n>>>\n` : ``,
    `TRANSLATION FOR PAGE ${n}:\n<<<\n${page.text || "(nothing — no translation text was found for this page)"}\n>>>`,
    page.after_text ? `\nSTART OF THE NEXT PAGE'S TRANSLATION (context only, do not review):\n<<<\n${page.after_text}\n>>>` : ``,
  ].join("\n");
}

function extractJson(text) {
  const t = String(text || "").trim();
  try { return JSON.parse(t); } catch (e) {}
  const fence = t.match(/```(?:json)?\s*([\s\S]*?)```/);
  if (fence) { try { return JSON.parse(fence[1]); } catch (e) {} }
  const a = t.indexOf("{"), b = t.lastIndexOf("}");
  if (a >= 0 && b > a) { try { return JSON.parse(t.slice(a, b + 1)); } catch (e) {} }
  return null;
}

class RetryLater extends Error {
  constructor(msg, delay) { super(msg); this.delay = delay; }
}

async function askClaude(env, prompt, top, bottom) {
  const base = (env.ANTHROPIC_BASE_URL || "https://api.anthropic.com").replace(/\/$/, "");
  let res;
  try {
    res = await fetch(base + "/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({
        model: env.MODEL || "claude-opus-5-5",
        max_tokens: 12000,
        messages: [{
          role: "user",
          content: [
            { type: "image", source: { type: "base64", media_type: "image/jpeg", data: top } },
            { type: "image", source: { type: "base64", media_type: "image/jpeg", data: bottom } },
            { type: "text", text: prompt },
          ],
        }],
      }),
      signal: AbortSignal.timeout(300_000),
    });
  } catch (e) {
    throw new RetryLater("Couldn't reach Claude (" + (e.name || "network") + ").", 60);
  }
  if (res.status === 429 || res.status === 529 || res.status >= 500) {
    const ra = parseInt(res.headers.get("retry-after") || "", 10);
    throw new RetryLater("Claude is busy (HTTP " + res.status + ").", Number.isFinite(ra) ? Math.min(Math.max(ra, 10), 600) : 90);
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const msg = (data && data.error && data.error.message) || ("HTTP " + res.status);
    if (res.status === 401) throw new Error("The Anthropic API key is wrong or missing. Ask the admin to check ANTHROPIC_API_KEY.");
    if (res.status === 400 && /credit|balance|billing/i.test(msg)) throw new Error("The Anthropic account is out of credit. Ask the admin to add credit.");
    throw new Error("Claude refused the request: " + msg);
  }
  const text = (data.content || []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
  return { text, stop: data.stop_reason };
}

async function checkPage(env, jobId, pdfPage, attempts) {
  const DB = env.DB;
  const job = await DB.prepare("SELECT * FROM jobs WHERE id = ?").bind(jobId).first();
  if (!job || job.state === "stopped") return;
  const page = await DB.prepare("SELECT * FROM pages WHERE job_id = ? AND pdf_page = ?").bind(jobId, pdfPage).first();
  if (!page || page.status === "done") return;
  const imgs = (await DB.prepare("SELECT part, data FROM images WHERE job_id = ? AND pdf_page = ?").bind(jobId, pdfPage).all()).results;
  const top = imgs.find((i) => i.part === "top"), bottom = imgs.find((i) => i.part === "bottom");
  const fail = async (msg) => {
    await DB.prepare("UPDATE pages SET status = 'error', error = ?, checked_at = ? WHERE job_id = ? AND pdf_page = ?").bind(str(msg, 500), now(), jobId, pdfPage).run();
    await recompute(env, jobId);
  };
  if (!top || !bottom) return fail("The page image is missing. Start the check again with the PDF.");
  const rulesRow = await DB.prepare("SELECT value FROM settings WHERE key = 'rules'").first();
  const prompt = buildPrompt(job, page, (rulesRow && rulesRow.value || "").trim());

  let out;
  try {
    out = await askClaude(env, prompt, top.data, bottom.data);
  } catch (e) {
    if (e instanceof RetryLater && attempts < 6) throw e;
    return fail(e.message);
  }
  const parsed = extractJson(out.text);
  if (!parsed) {
    if (attempts < 2) throw new RetryLater("Answer wasn't readable.", 20);
    return fail(out.stop === "max_tokens" ? "Too many findings on this page for one answer." : "Claude's answer couldn't be read.");
  }
  const raw = Array.isArray(parsed.issues) ? parsed.issues : [];
  const sevs = ["serious", "minor", "check"];
  const rows = raw.filter((x) => x && typeof x === "object").map((x) => ({
    severity: sevs.includes(x.severity) ? x.severity : "check",
    type: str(x.type, 30), source: str(x.source, 1500), current: str(x.current, 1500), suggested: str(x.suggested, 2500), note: str(x.note, 600),
  }));
  if (page.marker_got != null && page.marker_expected != null && page.marker_got !== page.marker_expected) {
    rows.unshift({ severity: "minor", type: "reference", source: "Page " + page.book_page, current: "Page number line reads " + page.marker_got, suggested: "Change it to " + page.marker_expected, note: "Page number in the translation is out of sequence." });
  }
  const stmts = [DB.prepare("DELETE FROM issues WHERE job_id = ? AND pdf_page = ?").bind(jobId, pdfPage)];
  for (const r of rows) {
    stmts.push(DB.prepare("INSERT INTO issues (job_id, pdf_page, book_page, severity, type, source, current, suggested, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(jobId, pdfPage, page.book_page, r.severity, r.type, r.source, r.current, r.suggested, r.note));
  }
  stmts.push(DB.prepare("UPDATE pages SET status = 'done', error = NULL, skip = ?, checked_at = ? WHERE job_id = ? AND pdf_page = ?").bind(parsed.skip ? 1 : 0, now(), jobId, pdfPage));
  stmts.push(DB.prepare("DELETE FROM images WHERE job_id = ? AND pdf_page = ?").bind(jobId, pdfPage));
  for (let i = 0; i < stmts.length; i += 50) await DB.batch(stmts.slice(i, i + 50));
  await recompute(env, jobId);
}

/* ------------------------------------------------------------------ */
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    const user = await getUser(req, env);
    if (!user) return bad("Please sign in. This app is only for the team.", 401);
    try {
      return await handleApi(req, env, url, user);
    } catch (e) {
      return bad("Server error: " + (e && e.message ? e.message : String(e)), 500);
    }
  },

  async queue(batch, env, ctx) {
    for (const msg of batch.messages) {
      const { jobId, pdfPage } = msg.body || {};
      try {
        await checkPage(env, jobId, pdfPage, msg.attempts);
        msg.ack();
      } catch (e) {
        if (e instanceof RetryLater) msg.retry({ delaySeconds: e.delay });
        else {
          try {
            await env.DB.prepare("UPDATE pages SET status = 'error', error = ? WHERE job_id = ? AND pdf_page = ?").bind(str(e && e.message, 500), jobId, pdfPage).run();
            await recompute(env, jobId);
          } catch (e2) {}
          msg.ack();
        }
      }
    }
  },
};
