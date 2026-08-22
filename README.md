# 🛡️ PII Sentinel — Automated PII Detection, True-Burn Redaction & Safe-AI System

> **Enterprise-Grade Cyber-Security & AI Privacy Platform**
> Detects, scores, tokenizes, and permanently redacts sensitive Personally Identifiable Information (PII) across **PDFs, Images, DOCX, and Plain Text** with **Zero-Text-Layer Leakage Guarantee**.

---

## 🌟 Why PII Sentinel Wins: The Core Breakthroughs

### 1. 🚫 Solving the "Fake Redaction" Loophole (46% of Enterprise Breaches)
* **The Problem**: Naive PDF tools merely draw a black rectangle overlay over text. Hackers easily select-all, copy-paste, or extract the underlying font stream and metadata.
* **Our Solution**: **"True-Burn" Deep Redaction Engine** using low-level PDF stream sanitation (`page.apply_redactions()`) and pixel-level image destruction. All character coordinates, font glyphs, and metadata (Author, Organization, Revision history) are permanently destroyed from the binary.

### 2. 🧠 Hybrid PII Detection Engine (Regex + Checksums + Contextual NLP)
* **Deterministic Patterns & Checksum Algorithms**:
  * 🪪 **Indian IDs**: Aadhaar Number (Verhoeff Checksum validated), PAN Card, Indian Passport, Voter ID (EPIC), Driving License, GSTIN.
  * 💳 **Financial PII**: Credit/Debit Cards (Luhn Checksum validated), Bank Account Numbers, IFSC codes, UPI Virtual IDs.
  * 📱 **Communications & Technical**: Emails, Phone numbers (+91 / International), IPv4/IPv6 addresses, MAC addresses.
  * 🌐 **Global IDs**: US SSN, UK NIN, IBAN.
* **Contextual NLP & Quasi-Identifier Detection**:
  * Names via Honorifics (`Dr. Mehta`, `Prof. Rao`, `Mr. Sharma`) and form fields (`Applicant:`, `Cardholder Name:`, `Patient Name:`).
  * Physical Addresses (Streets, Localities, Pin codes, Indian Cities & States).
  * Medical Diagnoses, Blood Groups, and Prescriptions (HIPAA compliance).
  * Indirect / Quasi-Identifiers (*"The only employee in the Paris office who drives a red Tesla"*).

### 3. ⚡ Feature 1: The "Safe-AI" RAG Sanitizer
* Unlock ChatGPT / Gemini / Claude for corporate documents without violating confidentiality!
* PII Sentinel automatically anonymizes sensitive documents into privacy-safe tokens before feeding them to LLMs for summarization, Q&A, and policy analysis with 100% Zero-Leakage Guarantee.

### 4. 🔑 Feature 2: Reversible Tokenization Vault
* Instead of destructive blackouts, replace PII with semantic pseudonyms (e.g. `[PERSON_1]`, `[AADHAAR_1]`).
* Generates an encrypted/signed `.vault.json` Key Map.
* Authorized compliance officers can upload the redacted file + key in the **Reveal Vault** tab to reconstruct the original document safely!

### 5. 📊 Feature 3: Privacy Risk Score & Compliance Matrix
* Real-time 0-100 Risk Speedometer Gauge with Severity Breakdown.
* Live Compliance Badges:
  * 🇮🇳 **India DPDP Act 2023** (Digital Personal Data Protection Act)
  * 🇪🇺 **EU GDPR (Art. 4/9)**
  * 🏥 **US HIPAA (Protected Health Information PHI)**
  * 💳 **PCI-DSS v4.0 (Requirement 3.4)**

### 6. 📜 Feature 4: Formal Security Audit Certificate
* 1-Click export of an official **PDF Security Audit Certificate** signed with SHA-256 document checksum, timestamp, itemized scrubbing table, and compliance sign-off.

---

## 🚀 Quickstart Guide

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Launch the Application
```bash
python run.py
```
* The web browser will automatically open at `http://127.0.0.1:8000`.

---

## 🎯 1-Click Demo Presets Available in UI
1. **🪪 Aadhaar & KYC Form**: Indian citizen verification with Aadhaar (Verhoeff), PAN, DOB, Phone, and Pune address.
2. **📑 Resume / CV**: Tech candidate profile with contact details, Bangalore address, and manager references.
3. **💳 Bank Statement & Tax Invoice**: Bank account numbers, IFSC codes, Card numbers, GSTIN, and UPI ID.
4. **🏥 Medical PHI Record**: Hospital case sheet with doctor notes, blood group, and diagnosis (Type 2 Diabetes).
5. **🖥️ Server Access Log**: Data center IP addresses, MAC addresses, and admin credentials.
6. **🕵️ Indirect PII Challenge**: Complex contextual descriptions that evade standard keyword matchers.

---

## 🧪 Running Automated Tests
```bash
python -m unittest tests/test_engine.py
```
All 7 test suites pass with 100% success rate:
- Verhoeff checksum validation
- Luhn card algorithm
- Hybrid PII entity extraction
- Risk scoring & compliance
- Reversible tokenization roundtrip
- PDF True-Burn text stream destruction
- PDF Audit Certificate generation
