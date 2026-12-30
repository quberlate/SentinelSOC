# SentinelSOC

AI-assisted SOC analytics demo for Windows and Linux security logs.

## Features
- Upload Windows EVTX or CSV logs, Linux auth/syslog TXT/LOG or CSV, and JSON events.
- Normalize events into a common schema.
- Detect heuristic patterns: repeated failed logins, successful login after failures, and privileged activity.
- Store events and alerts in SQLite.
- Review and update incidents.
- Optional AI alert explanations using the OpenAI API.
- Export CSV and HTML reports.

## Run locally
```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Tests
```bash
pytest -q
```

## AI configuration
Set `OPENAI_API_KEY` as an environment variable, or add it to `.streamlit/secrets.toml`:
```toml
OPENAI_API_KEY = "your_api_key_here"
OPENAI_MODEL = "gpt-4.1-mini"
```
Never commit API keys or real sensitive logs.

## Sample data
Use `sample_logs/linux_auth.log` and `sample_logs/windows_sample.csv` from the Log Ingestion page.
Select Linux for the Linux log and Windows for the Windows CSV.

## Important limitations
This is a learning/portfolio prototype, not an enterprise SIEM. Rules are heuristic and alerts need analyst validation. Uploaded logs are processed by the Streamlit server. Streamlit Cloud local files and SQLite are not durable storage; use managed database/object storage for production. The app does not collect logs directly from remote endpoints.
