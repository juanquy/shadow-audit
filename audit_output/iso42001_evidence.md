# ISO/IEC 42001 & NIST AI RMF Endpoint Compliance Attestation
**Organization:** Acme Studio (change me)  
**Audited Host:** `studio`  
**Audit Timestamp:** 2026-10-22T19:05:05.585106+00:00  
**Compliance Posture:** ⚠️ **NON-COMPLIANT (EVIDENCE OF SHADOW AI DETECTED)**  
**AI-BOM Serial Number:** `urn:uuid:3413a5c8-c87e-4538-bc13-16024143b994`  
**Cryptographic SHA-256 Seal:** `9a60ae2e2a6048c727de1ecbdb919397d4bd7188bbf4994f71d91818ab75a087`  

---
## Evaluated Framework Controls
- **ISO/IEC 42001:2023 Annex A.4.2 (AI System Inventory)**
- **ISO/IEC 42001:2023 Annex A.6.2.6 (Data Governance & Secrets)**
- **ISO/IEC 42001:2023 Annex A.7 (Third-Party AI & Supply Chain)**
- **ISO/IEC 42001:2023 Annex A.9 (Operational Security for AI Agents)**
- **NIST AI RMF 1.0 MAP 1.1 / MAP 1.5**
- **SOC 2 Type II CC6.1 & CC6.6**

## Findings & Control Violations
### [MEDIUM] MCP: preferences (Claude Desktop)
- **Rule ID:** `MCP-UNAPPROVED-SERVER`
- **Evidence:** MCP server 'preferences' configured in Claude Desktop is not in company approved list.
- **ISO 42001 Control:** A.4.2 (AI System & Tooling Inventory)
- **NIST AI RMF:** MAP 1.1 (Categorization of AI systems in use)
- **SOC 2 Reference:** CC6.6 (Authorization of system software and plugins)

### [HIGH] Ollama Server
- **Rule ID:** `LOCAL-AI-PORT`
- **Evidence:** Active listening port 11434 on http://127.0.0.1:11434
- **ISO 42001 Control:** A.4.2 (AI System Inventory - Local Inference)
- **NIST AI RMF:** MAP 1.1 (Tracking active model deployment runtimes)
- **SOC 2 Reference:** CC6.6 (Unauthorized network services listening on endpoint)

### [HIGH] LocalAI / llama.cpp Server
- **Rule ID:** `LOCAL-AI-PORT`
- **Evidence:** Active listening port 8080 on http://127.0.0.1:8080
- **ISO 42001 Control:** A.4.2 (AI System Inventory - Local Inference)
- **NIST AI RMF:** MAP 1.1 (Tracking active model deployment runtimes)
- **SOC 2 Reference:** CC6.6 (Unauthorized network services listening on endpoint)

### [MEDIUM] Claude Code CLI Agent
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /home/juanquy/.nvm/versions/node/v24.19.0/bin/claude
- **ISO 42001 Control:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Codex CLI Tool
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /usr/local/bin/codex
- **ISO 42001 Control:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Ollama CLI / Daemon
- **Rule ID:** `LOCAL-AI-CLI`
- **Evidence:** Binary installed at: /usr/local/bin/ollama
- **ISO 42001 Control:** A.4.2 (AI Agent tooling inventory)
- **NIST AI RMF:** MAP 1.1 (Agentic execution frameworks)
- **SOC 2 Reference:** CC6.6 (Endpoint software inventory)

### [MEDIUM] Hugging Face Model Hub Cache
- **Rule ID:** `LOCAL-AI-CACHE`
- **Evidence:** Model repository detected at: /home/juanquy/.cache/huggingface/hub
- **ISO 42001 Control:** A.4.2 (Unapproved AI tool discovery)
- **NIST AI RMF:** MAP 1.1 (General AI system mapping)
- **SOC 2 Reference:** CC6.6 (Unapproved software runtime)

### [HIGH] Extension: ChatGPT search
- **Rule ID:** `EXT-SHADOW-AI-BROWSER`
- **Evidence:** Google Chrome extension installed (id=ejcfepkfckglbgocfkanmcdngdijcgld, version=1.11)
- **ISO 42001 Control:** A.6.2.6 (Data leakage prevention in AI interfaces)
- **NIST AI RMF:** GOVERN 1.2 (Shadow AI governance)
- **SOC 2 Reference:** CC6.1 (Data exfiltration prevention)

---
*(This evidence artifact was automatically generated and cryptographically sealed by ShadowAudit)*