# 🛡️ SentinelSOC
### Security Operations & Event Monitoring Platform

**SentinelSOC** is a Python-based Security Operations Center (SOC) analytics dashboard built with Streamlit. It helps users ingest security logs, normalize events, identify suspicious activity, and manage detected incidents through a centralized interface.

🌐 **Live Demo:** [sentinelsoc-pratham.streamlit.app](https://sentinelsoc-pratham.streamlit.app/)

📦 **GitHub Repository:** [quberlate/SentinelSOC](https://github.com/quberlate/SentinelSOC)

---

## 🚀 Features

- **Multi-Format Log Ingestion** — Import Windows CSV/EVTX, Linux LOG/TXT/CSV, and JSON security logs.
- **Event Normalization** — Convert imported log records into a consistent event format.
- **Threat Detection** — Heuristic detection for:
  - Brute-force login activity
  - Successful login after repeated failures
  - Suspicious privileged activity
- **Security Dashboard** — View alert severity, detection activity, telemetry sources, and recent events.
- **Incident Management** — Review and manage detected security incidents.
- **SQLite Database** — Store normalized events and detection records locally.
- **Reports & Exports** — Export security information in CSV and HTML formats.
- **AI Analyst** — Coming Soon.

---

## 🧰 Tech Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| Streamlit | Interactive dashboard |
| SQLite | Local event storage |
| Pandas | Data processing |
| Plotly | Dashboard visualizations |
| Pytest | Testing |

---

## 📂 Project Structure

```text
SentinelSOC/
│
├── app.py
├── requirements.txt
├── README.md
├── sample_logs/
├── tests/
│
├── src/
│   ├── ingestion/
│   ├── detection/
│   ├── database/
│   ├── analytics/
│   ├── intelligence/
│   └── reports/
│
└── data/
```

---

## ⚙️ Installation & Local Setup

**1. Clone the repository**

```bash
git clone https://github.com/quberlate/SentinelSOC.git
cd SentinelSOC
```

**2. Install dependencies**

```bash
py -m pip install -r requirements.txt
```

**3. Run the application**

```bash
py -m streamlit run app.py
```

**4. Open in browser**

```text
http://localhost:8501
```

---

## 🧪 Run Tests

```bash
py -m pytest -v
```

---

## 🖥️ Dashboard Modules

| Module | Description |
|---|---|
| Dashboard | Security overview and alert statistics |
| Logs & Events | Import and inspect security logs |
| Threats | Review detected suspicious activity |
| AI Analyst | AI analysis interface — Coming Soon |
| Incidents | Incident tracking and management |
| Reports | Generate and export reports |
| Settings | Application settings |

---

## ☁️ Deployment

SentinelSOC is deployed using **Streamlit Community Cloud**.

- Repository: `quberlate/SentinelSOC`
- Branch: `main`
- Main file: `app.py`

🌐 **Live Application:** https://sentinelsoc-pratham.streamlit.app/

---

## 🔐 Security & Limitations

- SentinelSOC is a defensive security analytics and learning project.
- Detection rules are heuristic-based and may produce false positives or miss threats.
- Alerts should be validated by a security analyst before taking action.
- The current application is an upload-based prototype, not a continuously connected enterprise SIEM.
- SQLite storage on hosted environments may not persist across restarts or redeployments.
- AI Analyst functionality is currently marked as Coming Soon.

---

## 🎯 Project Goals

- Understand SOC workflows and security event monitoring.
- Practice Python-based log ingestion and normalization.
- Build foundational threat detection logic.
- Visualize security events and alerts.
- Develop practical cybersecurity and blue-team skills.

---

## 👨‍💻 Author

**Pratham**

GitHub: [@quberlate](https://github.com/quberlate)

---

⭐ If you find this project interesting, consider starring the repository!

**SentinelSOC — Monitor. Detect. Investigate.**
