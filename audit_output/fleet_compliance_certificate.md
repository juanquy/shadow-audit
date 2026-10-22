# Master Fleet ISO/IEC 42001 & NIST AI RMF Compliance Certificate
**Organization:** Acme Health Technologies  
**Fleet Coverage:** 1 Workstations (studio)  
**Audit Timestamp:** 2026-10-22T19:05:13.149504+00:00  
**Compliance Posture:** ⚠️ **NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)**  
**License Tier:** `GROWTH` (Status: Active / Validated)  
**Company AI-BOM Identifier:** `urn:uuid:87a77f69-ed8e-4116-a2e7-95db05169b68`  
**Master Cryptographic SHA-256 Seal:** `1a4e8fac0d095b772cdc0b2d5fc6282b6adebe1fcb4be64e31a8341bbbb82222`  

---
## Fleet Executive Summary
- **Workstations Inspected:** 1
- **Total Discovered AI Assets (AI-BOM):** 8
- **Total Risk Findings:** 8 (High: 3, Medium: 5, Low: 0)

---
## Evaluated Framework Controls
- **ISO/IEC 42001:2023 Annex A.4.2** — Organization-Wide AI Asset & Tooling Inventory
- **ISO/IEC 42001:2023 Annex A.6.2.6** — AI Credential Governance & Data Exfiltration Prevention
- **ISO/IEC 42001:2023 Annex A.7** — Third-Party AI Supply Chain & Model Context Protocol Security
- **ISO/IEC 42001:2023 Annex A.9** — Autonomous Agent Tooling & Operational Isolation
- **NIST AI RMF 1.0 (MAP 1.1 / MAP 1.5)** — AI Component Identification & Risk Mapping
- **SOC 2 Type II (CC6.1 & CC6.6)** — Logical Access & Endpoint AI Tool Authorization

## Fleet Findings & Evidence Register
### [MEDIUM] MCP: preferences (Claude Desktop) (Host: `studio`)
- **Rule ID:** `MCP-UNAPPROVED-SERVER`
- **Evidence:** MCP server 'preferences' configured in Claude Desktop is not in company approved list.
- **ISO 42001 Mapping:** A.4.2 (AI System & Tooling Inventory)
- **NIST AI RMF Mapping:** MAP 1.1 (Categorization of AI systems in use)
- **SOC 2 Reference:** CC6.6 (Authorization of system software and plugins)

### [HIGH] Ollama Server (Host: `studio`)
- **Rule ID:** `LOCAL-AI-PORT`
- **Evidence:** Active listening port 11434 on http://127.0.0.1:11434
- **ISO 42001 Mapping:** A.4.2 (AI System Inventory - Local Inference)
- **NIST AI RMF Mapping:** MAP 1.1 (Tracking active model deployment runtimes)
- **SOC 2 Reference:** CC6.6 (Unauthorized network services listening on endpoint)

### [HIGH] LocalAI / llama.cpp Server (Host: `studio`)
- **Rule ID:** `LOCAL-AI-PORT`
- **Evidence:** Active listening port 8080 on http://127.0.0.1:8080
- **ISO 42001 Mapping:** A.4.2 (AI System Inventory - Local Inference)
- **NIST AI RMF Mapping:** MAP 1.1 (Tracking active model deployment runtimes)
- **SOC 2 Reference:** CC6.6 (Unauthorized network services listening on endpoint)

### [MEDIUM] Claude Code CLI Agent (Host: `studio`)
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /home/juanquy/.nvm/versions/node/v24.19.0/bin/claude
- **ISO 42001 Mapping:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF Mapping:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Codex CLI Tool (Host: `studio`)
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /usr/local/bin/codex
- **ISO 42001 Mapping:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF Mapping:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Ollama CLI / Daemon (Host: `studio`)
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /usr/local/bin/ollama
- **ISO 42001 Mapping:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF Mapping:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Hugging Face Model Hub Cache (Host: `studio`)
- **Rule ID:** `LOCAL-AI-CACHE`
- **Evidence:** Model repository detected at: /home/juanquy/.cache/huggingface/hub
- **ISO 42001 Mapping:** A.4.2 (Unapproved AI tool discovery)
- **NIST AI RMF Mapping:** MAP 1.1 (General AI system mapping)
- **SOC 2 Reference:** CC6.6 (Unapproved software runtime)

### [HIGH] Extension: ChatGPT search (Host: `studio`)
- **Rule ID:** `EXT-SHADOW-AI-BROWSER`
- **Evidence:** Google Chrome extension installed (id=ejcfepkfckglbgocfkanmcdngdijcgld, version=1.11)
- **ISO 42001 Mapping:** A.6.2.6 (Data leakage prevention in AI interfaces)
- **NIST AI RMF Mapping:** GOVERN 1.2 (Shadow AI governance)
- **SOC 2 Reference:** CC6.1 (Data exfiltration prevention)

---
*(This fleet compliance certificate was cryptographically generated and signed by ShadowAudit)*