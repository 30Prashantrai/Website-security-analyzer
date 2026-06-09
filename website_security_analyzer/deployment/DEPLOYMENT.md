# Deployment Guide

This app is ready for local, Docker, VM, and managed Streamlit deployment. Public deployment still requires a hosting account or server with outbound HTTP/HTTPS access.

## Local Production Run

```powershell
cd C:\Users\prash\Documents\Codex\2026-05-31\create-a-complete-production-ready-streamlit\website_security_analyzer
..\.venv\Scripts\streamlit run app.py --server.address=0.0.0.0 --server.port=8501 --server.headless=true
```

Health check:

```powershell
..\.venv\Scripts\python deployment\healthcheck.py
```

## Docker

```powershell
cd C:\Users\prash\Documents\Codex\2026-05-31\create-a-complete-production-ready-streamlit\website_security_analyzer
docker build -t website-security-analyzer-ai .
docker run --rm -p 8501:8501 --env-file .env website-security-analyzer-ai
```

## Docker Compose

```powershell
docker compose up --build -d
```

If you use optional AI providers, pass those keys through your deployment platform or add them to a local `.env` and run Docker manually with `--env-file .env`.

Open:

```text
http://localhost:8501
```

## Streamlit Community Cloud

1. Push `website_security_analyzer/` to a GitHub repository.
2. Create a Streamlit Community Cloud app.
3. Set the main file path to `app.py`.
4. Add secrets for optional AI providers:

```toml
OPENAI_API_KEY = ""
GEMINI_API_KEY = ""
OPENROUTER_API_KEY = ""
```

## Render

Use these settings:

- Environment: Python
- Build command: `pip install -r requirements.txt`
- Start command: `streamlit run app.py --server.address=0.0.0.0 --server.port=$PORT --server.headless=true`

## Railway or Heroku-Compatible Hosts

The included `Procfile` starts Streamlit on `$PORT`.

## Security Notes

- Put this behind authentication before exposing it to untrusted users.
- Consider domain allowlists if users should only scan owned assets.
- Keep the passive-only model intact. Do not add exploit probes, credential validation, brute force logic, or port scanning.
- Store API keys as platform secrets, not inside source files.
