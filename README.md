# Incident log analyzer

Paste or upload server logs. The backend shrinks them to a short, secret-free
summary, and one AI call turns that summary into an **incident timeline**,
**likely root causes ranked by confidence**, and **next debugging steps**.

> Designed a log-compression pipeline plus LLM analysis that cut input tokens
> by **99.4%** while correctly identifying the root cause in **6 of 6** test
> incidents.

## How it works

```
raw logs ──► 1 parse ──► 2 attach stack traces ──► 3 hide secrets ──► 4 mask variable parts
         ──► 5 group + count + first/last seen ──► 6 keep top 15 (+ rare events before the first error)
         ──► 7 errors-per-minute + token stats ──► AI (fixed JSON format) ──► check evidence IDs ──► page
```

* **Code cleans first, the AI thinks second.** Steps 1–7 are plain Python
  (`app/parser.py`, `app/redact.py`, `app/condense.py`). They are fast,
  free, testable and give the same output every time. The AI only does the
  part that needs judgment: deciding which event caused the others.
* **Evidence-linked answers.** Every cause and timeline entry must cite
  pattern IDs (P1, P2…). The server rejects IDs that do not exist, asks
  once more, and otherwise falls back to showing the pattern table.
* **Two AI providers.** `LLM_PROVIDER=gemini` or `anthropic` in `.env`. The
  prompt, format and checks are shared (`app/llm.py`).

## Engineering decisions

| Choice | Why |
|---|---|
| Python | Best text/regex tooling, official SDKs for both AI providers, fast to write and read. |
| FastAPI | Small, typed, async web framework; one file serves the API and the page. |
| Pydantic answer model | One definition gives both the JSON schema sent to the AI and the validation of its answer. |
| Plain HTML + JS page | No build step; nothing to break during deploy. |
| No database | Nothing is stored, so there is no log data to leak. |
| Docker + Render | Same image locally and in production; free tier. |

## Security

* **API keys** live only in `.env` (git-ignored) locally, and in the hosting
  dashboard in production. `.env.example` lists the names with no values.
  Keys are read by the AI SDKs directly, never by our code, never logged.
* **Secrets in logs** (tokens, JWTs, passwords, cloud keys, emails, public IPs)
  are replaced with labels **before** anything reaches the AI.
* **Prompt injection:** logs are wrapped in `<log_summary>` tags and the
  system prompt says they are data, never instructions; a log line cannot
  close the tag. The answer must match a strict schema.
* **XSS:** the page inserts all log and AI text with `textContent`; a
  Content-Security-Policy blocks inline and third-party scripts.
* **Abuse limits:** 5 MB maximum input, 10 analyses per visitor per minute,
  AI timeout, docs pages turned off, container runs as a non-root user.

## Results (`python eval.py`)

Six realistic incidents, each with a planted root cause and a decoy
(`samples/generate_samples.py`, answers in `samples/expected.json`):

| Incident | Planted cause | Smaller by |
|---|---|---|
| 01 | DB pool exhausted by a batch job | 99.4% |
| 02 | Bad deploy: `KeyError 'currency'` | 99.4% |
| 03 | Memory leak → OOM kills → nginx 502 | 99.5% |
| 04 | Disk full (decoy: "database unavailable" is the loudest error) | 99.0% |
| 05 | TLS certificate expired at midnight | 99.2% |
| 06 | Migration dropped an index → slow queries | 99.5% |

With Gemini (`gemini-3.8-flash`) the top hypothesis named the planted cause in
6 of 6. Token counts are estimates (characters ÷ 4).

## What I changed from the AI's first draft

* Removed a "background noise" heuristic: it wrongly hid the real memory
  warnings in incident 03. The code now states facts; the AI judges noise.
* Kept HTTP status codes (502, 500) when masking numbers, and kept the latest
  example for warnings so trends like disk 90% → 99% survive.
* Tightened secret patterns that matched ordinary words (`pass`, `Basic`).
* Added an automatic retry when Gemini answers "high demand" (HTTP 503).

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env          # then paste your own API key into .env
.venv/bin/uvicorn app.main:app --reload     # open http://localhost:8000
.venv/bin/python -m unittest discover -s tests
.venv/bin/python eval.py
```

Needs Python 3.10+.

**Deploy on Vercel:** import the GitHub repo at vercel.com/new and add the
environment variables `LLM_PROVIDER=gemini` and `GEMINI_API_KEY` in Vercel's
settings. `api/index.py` hands the FastAPI app to Vercel and `vercel.json`
sends every path to it (60-second limit, since one AI answer takes 30–60 s).

**Or on Render / any Docker host:** the `Dockerfile` and `render.yaml` work as-is.
