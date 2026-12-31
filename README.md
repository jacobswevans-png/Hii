# Nexus AI

Nexus AI is a self-hostable AI provider and agent platform starter. It includes a dashboard, configurable agents, API-key management, usage counters, and an OpenAI-compatible API.

## What it is (and is not)

This project is an **AI gateway and agent orchestration layer**. It does not contain a newly trained foundation model. In demo mode it returns clearly labelled demo responses. To generate real AI responses, connect an external OpenAI-compatible provider using server-side environment variables.

## Requirements

- Node.js 20+
- npm

## Run locally

```bash
npm install
cp .env.example .env
npm start
```

Open `http://localhost:3000`. On first visit, create the administrator account. Use a strong password.

## Connect a model provider

Edit the server environment variables (or your host's Secrets panel):

```env
AI_BASE_URL=https://api.openai.com/v1
AI_API_KEY=your-provider-secret
AI_MODEL=gpt-4o-mini
```

Restart the server. Do not put `AI_API_KEY` in browser JavaScript, commit it to Git, or share it publicly. Providers compatible with the OpenAI chat-completions API can be used by changing `AI_BASE_URL`, `AI_API_KEY`, and `AI_MODEL`.

## API

Create an API key in **API Keys** in the dashboard. Copy it immediately; the full key is only displayed once.

List models:

```bash
curl http://localhost:3000/v1/models \
  -H "Authorization: Bearer YOUR_NEXUS_API_KEY"
```

Chat completion:

```bash
curl http://localhost:3000/v1/chat/completions \
  -H "Authorization: Bearer YOUR_NEXUS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}'
```

## Deployment and security checklist

- Deploy on a Node.js host with persistent disk storage. The SQLite database is `nexus.sqlite`; back it up.
- Set `NODE_ENV=production`, `COOKIE_SECURE=true`, and a long random `SESSION_SECRET` (session signing can be extended for your deployment).
- Use HTTPS. Restrict dashboard access. Back up the database.
- Configure host-level secrets for the provider key.
- Add email verification, password reset, team/role management, billing, quotas, audit logs, and stronger production session management before offering this as a public multi-tenant service.
- The initial setup route is disabled after the first owner account is created. Keep the database private.

## Current starter limitations

- Single-owner dashboard account setup; no public user registration.
- API keys are stored as SHA-256 hashes; the full secret is not recoverable.
- Rate limits are in-memory and per-process.
- Agent chat requests are stateless in this starter (conversation persistence is a future extension).
- Usage tracking counts requests, not tokens or provider costs.
