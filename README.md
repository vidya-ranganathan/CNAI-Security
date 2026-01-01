# Cloud Native AI Security Framework

Cloud-native AI-powered supply chain security analyzer. Scans Docker images with Grype, analyzes with local Phi-4-mini LLM, delivers executive security reports in seconds.
<img width="838" height="790" alt="image" src="https://github.com/user-attachments/assets/4f5a8548-8d52-4a03-8da2-3cb13ee52b93" />


## ✨ Features

- **Production-grade vulnerability scanning** (Grype)
- **Local AI analysis** (Phi-4-mini via Ollama - no cloud)
- **Executive summaries with risk scores** (A-F)
- **Dynamic reporting** - works with any Docker image
- **Fast** - ~60s end-to-end analysis
- **Offline** - Complete response out of local execution


# **LIVE DEMO (snapshot)**
<img width="1962" height="1295" alt="image" src="https://github.com/user-attachments/assets/d659ec76-70d7-4ae7-ae8c-7f90357799e5" />

# ** Quick Start **
- Clone the repo
  - git clone https://github.com/aulabsindia/CNAI-Security
  - cd CNAI-Security
- Local install
  - ./setup.sh
- Activate virtual environment:
  - source venv/bin/activate
- Query:
  - python main.py "Analyze ubuntu:22.04"

## 🛠️ Use Cases

- **CI/CD Pipeline** - Block vulnerable images before deployment
- **Security Dashboard** - Executive reporting with A-F risk scores
- **Supply Chain Audit** - Validate vendor container images
- **Compliance Reporting** - Automated SBOM + vulnerability reports


## 🗺️ Roadmap

| Phase | Features | Timeline |
|-------|----------|----------|
| **MVP** | Grype + Phi-4-mini analysis | 01-01-2026 |
|  **v1.0** | Docker image + REST API | Q1 2026 |
|  **v1.1** | Multi-container image evaluation | Q1 2026 |
|  **v2.0** | Kubernetes Manifests integration | Q1 2026 |
|  **v3.0** | Addition of new tools for SBOM | Q3 2026 |

## License
Apache 2.0 - Contributions welcome!




