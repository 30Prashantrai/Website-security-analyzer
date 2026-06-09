# Streamlit Community Cloud Deployment

This repository is ready for Streamlit Community Cloud.

## Main File

Use this as the Streamlit app entry point:

```text
streamlit_app.py
```

## Deploy Steps

1. Push this project folder to a GitHub repository.
2. Go to Streamlit Community Cloud.
3. Click **Create app**.
4. Choose the GitHub repository and branch.
5. Set **Main file path** to:

```text
streamlit_app.py
```

6. Click **Deploy**.

## Optional AI Secrets

In Streamlit Cloud, open **App settings > Secrets** and add only the provider keys you need:

```toml
OPENAI_API_KEY = ""
OPENAI_MODEL = "gpt-4o-mini"

GEMINI_API_KEY = ""
GEMINI_MODEL = "gemini-1.5-flash"

OPENROUTER_API_KEY = ""
OPENROUTER_MODEL = "openai/gpt-4o-mini"
```

The app works without these secrets when AI provider is set to `none`.

## Security Reminder

Expose this tool only to users authorized to scan the websites they submit. The application performs passive checks only, but public deployment should still use access controls if the app is intended for a private team.

