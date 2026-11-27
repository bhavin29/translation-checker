# Translation Checker

A small web app for a translation team. Give it the original book (a PDF in Google Drive, scanned pages are fine) and its translation (a Google Doc, or .docx / .txt in Drive). Files can also be uploaded from the computer or pasted. The app sends each page to Claude and builds a page-by-page correction list: wrong meaning, misread words, wrong years and names, missing footnotes, and so on. The whole team sees every check, ticks corrections off as they fix them, and downloads the list as a spreadsheet.

It runs on Cloudflare (free plan) and calls Claude through the Anthropic API with your organisation's API key. Team members don't need Claude accounts. They sign in with their email address and a one-time code.

```
Browser ──upload pages──▶ Cloudflare Worker ──▶ D1 database (checks, pages, corrections)
                                │
                                └──▶ Queue ──▶ one page at a time ──▶ Anthropic API (Claude)
```

After the page images are uploaded (a minute or two), people can close the browser. Checking continues on the server at about one minute per page.

---

## What you need

| | |
|---|---|
| A Cloudflare account | Free. https://dash.cloudflare.com/sign-up |
| An Anthropic API account with credit | https://console.anthropic.com: sign in (you can use the same email as your Claude account), add credit and create an API key. API usage is billed separately from a Claude Pro / Max / Team subscription. Set a monthly spend limit there. |
| Node.js 20 or newer on one computer | Only the person who deploys needs it. https://nodejs.org |

## Deploy (about 20 minutes, one time)

Open a terminal in this folder and run the steps in order.

**1. Install the tools and log in to Cloudflare**

```bash
npm install
npx wrangler login
```

**2. Create the database**

```bash
npx wrangler d1 create translation-checker
```

The command prints a `database_id`. Open `wrangler.jsonc` and paste it in place of `PASTE-YOUR-D1-DATABASE-ID-HERE`. Then create the tables:

```bash
npm run db:init
```

**3. Create the queue**

```bash
npx wrangler queues create translation-checker-pages
```

**4. Add your Anthropic API key** (it is stored encrypted on Cloudflare and never sent to browsers)

```bash
npx wrangler secret put ANTHROPIC_API_KEY
```

Paste the key when it asks.

**5. Deploy**

```bash
npm run deploy
```

It prints the app's address, for example `https://translation-checker.<your-name>.workers.dev`. If you open it now, the page loads but every action says **"Please sign in"**. That's expected: nobody can use the API key until login is turned on in the next step.

**6. Turn on team login (Cloudflare Access, free for up to 50 people)**

1. In the Cloudflare dashboard, open **Zero Trust**. The first time, it asks you to choose a team name and the **Free** plan. Your team domain will be `https://<team-name>.cloudflareaccess.com`.
2. Go to **Workers & Pages** → **translation-checker** → **Access**, and choose to protect this Worker behind Access. (Cloudflare's guide: https://developers.cloudflare.com/workers/configuration/cloudflare-access/)
3. In the Access policy, choose **Allow** and add a rule **Emails** listing your team members' email addresses. Leave the login method as **One-time PIN**: people type their email address and receive a code.
4. Open the Access application (**Zero Trust** → **Access** → **Applications** → the translation-checker app) and copy its **Application Audience (AUD) Tag**.
5. In `wrangler.jsonc`, set:
   - `ACCESS_TEAM_DOMAIN` to your team domain, e.g. `https://my-team.cloudflareaccess.com`
   - `ACCESS_AUD` to the AUD tag
6. Deploy again:

```bash
npm run deploy
```

**7. Try it**

Open the app's address, sign in with your email and the code you receive, and run a small check of **3 pages** first. Then send the address to the team.

## Google Drive links

Team members paste two links: the PDF of the original book and the translation (a Google Doc, or a .docx / .txt file in Drive).

**Simplest: share files by link.** In Google Drive, open the file → **Share** → **General access** → **Anyone with the link** → **Viewer**. It works with no extra setup.

**For files that must stay private: a Google service account** (optional, about 10 minutes). The app reads only files you share with it.

1. Go to https://console.cloud.google.com, create a project (any name), and enable the **Google Drive API** for it.
2. **IAM & Admin** → **Service accounts** → **Create service account** (any name, no roles needed). Open it → **Keys** → **Add key** → **JSON**. A .json file downloads.
3. Store the whole file as a secret:

   ```bash
   npx wrangler secret put GOOGLE_SERVICE_ACCOUNT_JSON < downloaded-key.json
   ```

4. Share the books' Drive folder with the service account's email (it ends in `iam.gserviceaccount.com`) as **Viewer**. The app's form then shows that email to the team.

The app tries the service account first and falls back to the public link.

## Everyday use

- **Add or remove a team member:** edit the email list in the Access policy (Zero Trust → Access → Applications → the app → Policies). Nothing else changes.
- **Cheaper or more careful checking:** in `wrangler.jsonc`, `MODEL` is `claude-opus-5-5` (the most careful). Set it to `claude-sonnet-5-5` to spend less per page, then `npm run deploy`.
- **House style and glossary:** the **Team rules** page in the app. Every check follows it.
- **A check is stuck or stopped:** open it, press **Stop checking**, then **Continue checking**. Pages that failed (for example while the API was busy) can be sent again with **Try the failed pages again**.
- **Upload interrupted** (the browser was closed during the upload): open the check, attach the same PDF and press **Upload remaining pages**.

## Costs

- **Cloudflare:** the free plan covers this app for a small team (Workers, D1, Queues and Access for up to 50 users).
- **Anthropic:** you pay per page checked. Each page sends two page images plus the matching translation text, and gets back the list of corrections. Check the current prices at https://www.anthropic.com/pricing and set a monthly limit in the Anthropic Console so there are no surprises.

## Troubleshooting

| What you see | What to do |
|---|---|
| "Please sign in" on every action after step 6 | `ACCESS_TEAM_DOMAIN` or `ACCESS_AUD` in `wrangler.jsonc` doesn't match the Access application. Copy them again, then `npm run deploy`. |
| "Can't open this Drive file" | The file isn't shared as "Anyone with the link" (or with the service account). Fix the sharing in Drive and press Start again. |
| Pages fail with "The Anthropic API key is wrong or missing" | Run `npx wrangler secret put ANTHROPIC_API_KEY` again with a valid key. |
| Pages fail with "out of credit" | Add credit in the Anthropic Console, then press **Try the failed pages again**. |
| Pages fail with "Exceeded CPU" in the Worker logs (Workers & Pages → translation-checker → Logs) | The free plan's CPU allowance was too small for a large page image. Upgrade to Workers Paid ($5 a month) and add `"limits": { "cpu_ms": 30000 }` to `wrangler.jsonc`. |
| Checking is slow | New Anthropic accounts have low rate limits. Pages wait and retry by themselves. Limits go up as the account is used. |

## Running it on your own computer (for testing)

Create a file named `.dev.vars` in this folder:

```
DEV_NO_LOGIN=true
ANTHROPIC_API_KEY=sk-ant-...
```

Then:

```bash
npm run db:init:local
npm run dev
```

Open http://127.0.0.1:8787. `DEV_NO_LOGIN` only works on your own computer; never set it on Cloudflare.

## Files

| File | What it is |
|---|---|
| `public/index.html` | The web page: forms, the corrections table, page rendering and upload |
| `src/worker.js` | The server: login check, API, and the queue worker that asks Claude about each page |
| `schema.sql` | Database tables |
| `wrangler.jsonc` | Cloudflare settings: database, queue, model, login settings |
