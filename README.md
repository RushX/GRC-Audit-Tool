# 🛡️ AuditCollector: Cryptographically Signed GRC Evidence Tool

> **A distributed audit architecture that separates "Evidence Collection" from "Compliance Verification" to prevent evidence tampering and to maintain completeness and accuracy.**

![Python Version](https://img.shields.io/badge/python-3.12-blue?style=for-the-badge&logo=python&logoColor=white)
![Security Standard](https://img.shields.io/badge/Security-HMAC_SHA256-green?style=for-the-badge&logo=security)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey?style=for-the-badge)

## The Problem: Evidence Integrity & "Screenshot Fatigue"

Modern IT audits face a crisis of trust and efficiency. The traditional workflow relies heavily on manual evidence collection, leading to three critical failures:

1.  **Dependency on Static Screenshots**
    * **The Issue:** Auditors often require administrators to take screenshots of configuration settings.
    * **The Impact:** Screenshots are "dead data." They cannot be indexed, validated mathematically, or easily searched. They impose a massive administrative burden on teams and are prone to human error (e.g., cropping out relevant lines).

2.  **Completeness and Accuracy (C&A) Gaps**
    * **The Issue:** For an audit to be compliant (SOC2, ISO 27001), evidence must be proven to be **Complete** (covering the full population) and **Accurate** (reflecting the true state at the time of the audit).
    * **The Impact:** A manual screenshot offers no cryptographic proof of *when* it was taken or if the data was filtered. There is no automated chain of custody linking the image to the actual system state.

3.  **Lack of Verifiable Automation**
    * **The Issue:** When compliance scripts run locally on an admin's machine, the auditor has no visibility into *how* the result was generated.
    * **The Impact:** This creates a "Black Box" scenario where the auditor must blindly trust the admin's self-assessment, breaking the fundamental principle of **Independence**.

**The Vulnerability:** A malicious administrator can simply edit the script on their local machine to force a "PASS" result, regardless of the actual system state.

## The Solution: Split-Brain Architecture
**AuditCollector** removes the decision-making logic from the untrusted client.

1.  **The Collector (Untrusted Agent):**
    * Runs as a compiled executable (`.exe`).
    * Fetches raw system data (e.g., `net accounts`).
    * **Signs** the raw output using **HMAC-SHA256** with an embedded secret key.
    * Does *not* know what "PASS" or "FAIL" is.

2.  **The Verifier (Trusted Auditor):**
    * Runs offline on the auditor's secure machine.
    * Validates the HMAC signature (detects tampering).
    * Applies the "Golden Policy" (Regex rules) to grade the evidence.

```mermaid
graph LR
    subgraph Untrusted_Zone ["Control Owner's Laptop/Server (Untrusted)"]
        A[Collector.exe] -->|Fetches Data| B(Raw Text)
        B -->|HMAC Signing| C[evidence_HOSTNAME/raw.json]
    end

    C -->|File Transfer| D

    subgraph Trusted_Zone ["Auditor's Machine (Secure)"]
        D[Verifier.py] -->|1. Check Signature| E{Valid?}
        E -- Yes --> F[2. Apply Policy Logic]
        E -- No --> G[TAMPERED DETECTED]
        F --> H[Final_Report.json]
    end
    
    style Untrusted_Zone fill:#ffeef0,stroke:#ff3333,stroke-width:2px
    style Trusted_Zone fill:#e6fffa,stroke:#00cc99,stroke-width:2px
```
## Proejct Structure
```
.
├── dist/                   # Compiled Executables
│   └── AuditCollector.exe  # The tool sent to Admins
├── src/
│   ├── collector.py        # Evidence gathering & HMAC signing
│   └── verifier.py         # Signature validation & Compliance logic
├── evidence_DESKTOP-ID/    # Auto-generated evidence folders
│   ├── raw_evidence.json   # Signed raw data
│   └── final_report.json   # Graded report (PASS/FAIL)
└── README.md
```
## How to Build & Run
**1. Build the Collector (The Agent)**
   We compile the Python script into a standalone binary so the Admin doesn't need to install Python or see the source code.
```code
# Uses PyInstaller to bundle the app
pip install pyinstaller
pyinstaller --onefile --name=AuditCollector src/collector.py
```
 *Artifact located at: dist/AuditCollector.exe*

**2. Run the Collection (Simulating the Control Owner/Admin)**
Run the executable. It creates a folder based on the machine's hostname.
```code
./dist/AuditCollector.exe
```
*Output: Created directory: evidence_DESKTOP-123/*

**3. Verify the Evidence (The Auditor)**
Run the verifier script. It scans all evidence_* folders in the directory.

```
python src/verifier.py
```
*Output: Checks HMAC signatures and generates final_report.json with PASS/FAIL grades.*

## 🔒 Security & Threat Model

| Attack Vector | Mitigation Strategy |
| :--- | :--- |
| **Evidence Tampering** | **HMAC-SHA256:** If the admin changes "999 days" to "90 days" in the JSON, the signature verification fails immediately. |
| **Logic Manipulation** | **Separation of Duties:** The Admin cannot change the passing criteria because the rules (Regex) exist *only* in `verifier.py`, which they never possess. |
| **Key Extraction** | **Compilation:** The Collector is compiled to binary. *Note: For production, we recommend using Cython or an external KMS for higher key security.* |
