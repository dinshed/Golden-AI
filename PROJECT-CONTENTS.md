# Harbour AI – code backup (23 Nov 2026)

Harbour AI (formerly Golden AI) is a secure student wellbeing chatbot.
This folder holds all of the project's code.

| Part | Where it runs | In this folder | Matches what's live? |
|---|---|---|---|
| Security filter (FastAPI) | Google Cloud Run, `security-filter`, europe-west2 | Top level of this folder: `app/`, `tests/`, `Dockerfile`, `requirements.txt`, `smoke_test.py`, `README.md` (with its own git history) | Not checked against Cloud Run: the Cloud Run project isn't visible from the Chrome account used. It matches the copy in the Claude project files. |
| Web app (frontend) | Firebase Hosting, https://golden-ai-1996b.web.app | `web-app/` | Yes. All 4 files match the live site byte for byte (23 Nov). |
| Chat workflow | n8n, workflow "Harbour AI" (id `pdbjNRJqHhkQfbfU`) | `n8n-workflow/` | Yes. Exported from the published version on 23 Nov. |
| Knowledge base | Qdrant collection `knowledge_base` | `knowledge-base/` | It's the source CSV (25 records) that was loaded into Qdrant. |

## How the parts connect
Student → web app (Google sign-in) → n8n chat webhook
(`harbourai.app.n8n.cloud/webhook/9900006e-…/chat`) → crisis check → security filter
`/v1/check-input` → Claude agent with Qdrant search → security filter `/v1/check-output` → reply.
Telegram messages go into the same n8n flow.

## Secrets (not stored in the backup files)
- **n8n export:** the `X-API-Key` in the two HTTP nodes is replaced with `REDACTED_FILTER_API_KEY`.
  After importing, paste the real key from `env.yaml` into those nodes.
- **`env.yaml`** (top level) holds the live security filter settings, including the API key.
  Don't share or commit it.
- n8n credentials (Qdrant, OpenAI, Anthropic, Telegram) stay in n8n. The export only references them by ID.

## Updating each part
- **Web app:** edit `web-app/public/`, then run `web-app/deploy.bat`, or run
  `firebase deploy --only hosting --project golden-ai-1996b` from `web-app/`.
- **Security filter:** from this folder, run
  `gcloud run deploy security-filter --source . --region europe-west2 --env-vars-file env.yaml`.
- **n8n:** in n8n, go to Workflows → Import from File, choose the JSON in `n8n-workflow/`,
  then add the API key.
