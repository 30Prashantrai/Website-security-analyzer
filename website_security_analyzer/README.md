# Website Security Analyzer AI

Website Security Analyzer AI is a production-ready Streamlit application for passive website security assessment. It inspects public website responses, frontend assets, metadata, TLS certificate details, cookies, forms, and configuration signals, then produces dashboard visualizations and exportable reports.

## Passive-Only Safety Model

This application only performs non-destructive checks against publicly accessible content.

Allowed checks include:

- HTTP header inspection
- SSL/TLS certificate inspection
- HTML and JavaScript analysis
- Bounded website crawling
- Public resource inspection
- Secret exposure detection
- Cookie, form, metadata, SEO, and health checks

The application does not perform SQL injection testing, XSS exploitation, command injection, authentication bypass, brute force attacks, port scanning, denial of service, malware deployment, vulnerability exploitation, password guessing, or unauthorized access attempts.

## Features

- Modern Streamlit dashboard
- URL validation, DNS resolution, redirect handling, timeouts, and SSL error handling
- Security header checks for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and cross-origin policies
- SSL/TLS certificate validity, expiry, issuer, hostname match, and self-signed detection
- Threaded bounded crawler for up to 50 internal pages
- Broken page, redirect chain, duplicate title, missing meta description, and missing canonical detection
- Cookie Secure, HttpOnly, and SameSite analysis
- Information disclosure checks for server/framework/version headers, comments, and directory listing indicators
- Frontend secret exposure detection using regex, entropy scoring, and contextual confidence
- JavaScript analysis for source maps, debug markers, console logging, endpoints, and exposed secrets
- HTML form analysis for HTTPS usage, password fields, autocomplete, and insecure submissions
- SEO and health checks for title, meta description, robots.txt, sitemap.xml, response time, page size, and asset counts
- Weighted risk engine with 0-100 score and severity breakdown
- Optional AI analyst reports using OpenAI, Gemini, OpenRouter, or Ollama
- PDF, CSV, and JSON exports
- Plotly risk gauge, severity pie chart, category bar chart, and exposure heatmap

## Project Structure

```text
website_security_analyzer/
|-- app.py
|-- Dockerfile
|-- docker-compose.yml
|-- Procfile
|-- .streamlit/
|   `-- config.toml
|-- deployment/
|   |-- DEPLOYMENT.md
|   `-- healthcheck.py
|-- modules/
|   |-- analyzer.py
|   |-- crawler.py
|   |-- headers_checker.py
|   |-- ssl_checker.py
|   |-- cookie_checker.py
|   |-- secret_scanner.py
|   |-- js_analyzer.py
|   |-- form_analyzer.py
|   |-- disclosure_checker.py
|   |-- health_checker.py
|   |-- risk_engine.py
|   |-- ai_analyzer.py
|   |-- report_generator.py
|   |-- models.py
|   `-- utils.py
|-- assets/
|-- reports/
|-- tests/
|   `-- smoke_test.py
|-- requirements.txt
|-- .env.example
`-- README.md
```

## Setup

Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Optional AI configuration:

```powershell
Copy-Item .env.example .env
```

Then edit `.env` and add the provider key you want to use. If no provider is configured, select `none` in the app to use the built-in offline summary.

## Run Locally

```powershell
streamlit run app.py
```

Open the local Streamlit URL shown in the terminal, usually `http://localhost:8501`.

## Deployment

The project includes deployment-ready artifacts:

- `Dockerfile` for container hosting
- `docker-compose.yml` for local or VM deployment
- `Procfile` for Heroku-compatible platforms
- `.streamlit/config.toml` for production Streamlit settings
- `deployment/healthcheck.py` for uptime checks
- `deployment/DEPLOYMENT.md` for detailed deployment commands

Docker:

```powershell
docker build -t website-security-analyzer-ai .
docker run --rm -p 8501:8501 website-security-analyzer-ai
```

Docker Compose:

```powershell
docker compose up --build -d
```

Render/Railway/Heroku-style start command:

```bash
streamlit run app.py --server.address=0.0.0.0 --server.port=$PORT --server.headless=true
```

## Usage

1. Enter a public website URL.
2. Choose the maximum number of pages, timeout, and optional AI provider.
3. Click **Analyze Website**.
4. Review summary cards, risk gauge, charts, findings, technical details, and AI recommendations.
5. Export PDF, CSV, or JSON reports.

## Verification

Run the smoke test:

```powershell
python tests\smoke_test.py
```

Health check a running deployment:

```powershell
python deployment\healthcheck.py
```

## Notes for Production Use

- Run the app from a controlled environment with outbound HTTP/HTTPS access.
- Keep request limits conservative and respect site owner policies.
- Treat any discovered value as sensitive. Do not validate or use credentials found in public assets.
- Put the dashboard behind authentication before exposing it to untrusted users.
- Consider domain allowlists if users should only scan owned assets.
- Store AI provider keys as deployment platform secrets, not source files.

