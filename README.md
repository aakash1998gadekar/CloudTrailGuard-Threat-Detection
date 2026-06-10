# 🔍 CloudTrailGuard — Cloud Threat Detection & Log Analysis Engine

<p align="center">
  <strong>AWS CloudTrail Log Analysis with Detection Rules & MITRE ATT&CK Cloud Matrix Mapping</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-0.111-009688?logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-Cloud_Matrix-red" />
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-green" />
</p>

---

## 📖 What is CloudTrailGuard?

**CloudTrailGuard** is a cloud threat detection engine that analyzes AWS CloudTrail logs to identify attack patterns, privilege escalation, data exfiltration, and persistence mechanisms. It applies 30+ Sigma-style detection rules and maps every alert to the MITRE ATT&CK Cloud Matrix.

### The Problem It Solves:
AWS CloudTrail generates thousands of events per hour. SOC teams can't manually review logs to spot anomalies — attackers use stolen keys, escalate privileges at 3 AM, and exfiltrate data in small chunks. It all looks "normal" unless you know what to look for.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **30+ Detection Rules** | Sigma-style rules for cloud attack patterns |
| 🎯 **MITRE ATT&CK Cloud** | Every alert maps to ATT&CK techniques |
| ⚡ **Attack Simulations** | 5 pre-built attack scenarios for testing |
| 📈 **Timeline Visualization** | Correlate events by time, user, and IP |
| ⚖️ **Severity Scoring** | Based on technique criticality + blast radius |
| 🐳 **Demo Mode** | Simulated attack logs — no AWS needed |

---

## 🚀 Quick Start

```bash
cd CloudTrailGuard
pip install -r requirements.txt
uvicorn backend.app.main:app --reload
# Open http://localhost:8001
```

---

## 💡 Skills Demonstrated

- ✅ Cloud log analysis (CloudTrail)
- ✅ Detection engineering (Sigma-style rules)
- ✅ MITRE ATT&CK Cloud Matrix
- ✅ Incident timeline reconstruction
- ✅ Alert correlation & triage
- ✅ Security automation

## 📄 License

MIT License
