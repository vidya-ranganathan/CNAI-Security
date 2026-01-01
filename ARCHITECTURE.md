## Architecture 
The Cloud Native AI Security framework comprises of multiple components including Grype tool powered by Phi-4-mini based SLM with Ollama. 
A detailed workflow of the architecture is as given below.

<img width="1174" height="1145" alt="image" src="https://github.com/user-attachments/assets/8e0aa5a9-6893-4e84-8d5d-12a4fa715c29" />


# Components Integration
1. Grype (Vulnerability Scanner)
- CNCF project - Production-grade CVE scanning
- Scans Docker layers → reports packages + vulns
- JSON output → Stats extraction pipeline

2. Ollama + Phi-4-mini (Local AI)
- Ollama: Local LLM server (localhost:11434)
- Phi-4-mini: 3.8B parameter model (2.5GB)
- /api/generate endpoint → Risk assessment
- Offline, zero-cost, enterprise-compliant

3. Workflow Orchestration
```
User Query
  ↓
Parser ──▶ "nginx:latest"
  ↓
Grype ──▶ JSON (~10s)
  ↓
Stats ──▶ {high:2, medium:17...}
  ↓
Ollama POST ──▶ Phi analyzes (~20s)
  ↓
Report ──▶ "Risk: B | Score: C"
```

# Performance
| Step | Component | Output | Time |
|------|-----------|--------|------|
| 1 | User Query | "Analyze nginx" | - |
| 2 | Parser | "nginx:latest" | Instant |
| 3 | Grype | Vulnerability JSON | ~10s |
| 4 | Stats | {high:2, medium:17} | Instant |
| 5 | Ollama/Phi | Risk analysis | ~20s |
| 6 | Report | "Risk \| Score" | Instant |
