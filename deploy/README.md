# Central AI governance stack

The heavy lifting happens once, here. Every app stays thin: it points its OpenAI-compatible client
at the gateway, uses its own virtual key and tags its calls.

| Service | What it does for governance |
|---|---|
| `gateway` (LiteLLM) | One virtual key per app, budgets, rate limits, model allowlists, spend logs |
| `pii-analyzer` / `pii-anonymizer` (Presidio) | Masks personal data before prompts leave and in replies |
| Langfuse (separate compose) | One tracing backend for every app, filtered by `app:<name>` tags |

## Run it

```bash
cp env.example .env          # replace every value
docker compose up -d
curl -s localhost:4000/health/liveliness
```

Tracing: run Langfuse with its own maintained compose file and join the two (the gateway reaches
it as `langfuse-web:3000`):

```bash
curl -fsSL -o langfuse-compose.yml https://raw.githubusercontent.com/langfuse/langfuse/main/docker-compose.yml
docker compose -f docker-compose.yml -f langfuse-compose.yml up -d
```

Then create a Langfuse project, put its keys in `.env` and restart the gateway.

## Give an app its key

```bash
toolairlock govern keyspec --app support-desk > key.json   # budget, limits, models, tags from the register
GATEWAY=http://localhost:4000 ./new-app-key.sh key.json
```

Store the returned key as the app's secret (the env var named in the register). The app's CI runs
`toolairlock govern check`, which reads this gateway with that same key: a LiteLLM key can read its
own limits and call log, so the check needs no admin rights.
