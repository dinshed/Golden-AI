# LLM security filter (FastAPI)

Layered input / document / output guard for the n8n wellbeing chatbot.

## Run locally
```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu   # smaller CPU-only build
pip install -r requirements.txt
pytest -q                                                 # no model needed
uvicorn app.main:app --host 127.0.0.1 --port 8000         # first start downloads the model (a few hundred MB)
python smoke_test.py                                      # in a second terminal, exercises the real classifier
```
Interactive docs: http://127.0.0.1:8000/docs

## Endpoints
| Endpoint | Use |
|---|---|
| `POST /v1/check-input` | `{text, session_id, channel}` before the agent. Use `sanitized_text` downstream. |
| `POST /v1/check-document` | `{text, source}` during RAG ingestion (stricter threshold). |
| `POST /v1/check-output` | `{text, session_id}` on the model's reply. Send `sanitized_text` to the user if `allowed`. |
| `GET /health` | status |

Response: `allowed`, `action` (`allow` / `block` / `rate_limited`), `risk_score`, `reasons`, `owasp`, `sanitized_text`, `pii_types`, `scores`.
**`reasons` are for your logs only. Never show them to the user.**

## Configuration (environment variables)
`FILTER_API_KEY` (send as `X-API-Key`), `CLASSIFIER_MODELS`, `BLOCK_THRESHOLD` (0.90), `DOCUMENT_BLOCK_THRESHOLD` (0.80),
`FAIL_CLOSED` (true), `MAX_INPUT_CHARS` (2000), `RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW_S` (20 / 60),
`PII_MODE_INPUT` (redact|flag|off), `ALLOWED_OUTPUT_DOMAINS` (e.g. `nhs.uk,samaritans.org,giveusashout.org`),
`SYSTEM_PROMPT_PATH` + `CANARY_TOKEN` (enable system-prompt-leak detection), `LOG_BLOCKED_TEXT` (false).

Example:
```bash
export FILTER_API_KEY=change-me
export ALLOWED_OUTPUT_DOMAINS=nhs.uk,samaritans.org,giveusashout.org
export SYSTEM_PROMPT_PATH=./system_prompt.txt     # paste your agent system prompt in this file
export CANARY_TOKEN=CANARY-$(openssl rand -hex 4) # also add this string to the agent's system prompt
```
