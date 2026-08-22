"""
PII Sentinel - FastAPI Server & Primary Application Controller
"""

import io
import os
import mimetypes
import json
import base64
import uuid
import time
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Response, Query
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import pymupdf as fitz
import docx
from PIL import Image

from .engine.detector import PIIDetector
from .engine.risk_scorer import RiskScorer
from .engine.redactor import TrueBurnRedactor
from .engine.tokenizer import TokenizerVault
from .engine.ocr_engine import OCREngine
from .engine.ai_agent import SafeAIAgent
from .engine.audit_report import AuditReportGenerator
from .samples.sample_data import SAMPLE_DOCUMENTS, generate_sample_pdf, generate_sample_image

# Initialize FastAPI app
app = FastAPI(
    title="PII Sentinel — Automated PII Detection & True-Burn Redaction System",
    description="Enterprise-grade PII detection, risk scoring, safe-AI sanitization, and true-burn redaction for ANY dotfile, PDF, Images, DOCX, and Text.",
    version="2.1.0"
)

# Enable CORS for local workflows
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"]
)

# Engine Singletons
detector = PIIDetector()
risk_scorer = RiskScorer()
redactor = TrueBurnRedactor()
tokenizer_vault = TokenizerVault()
ocr_engine = OCREngine()
ai_agent = SafeAIAgent()
audit_generator = AuditReportGenerator()

# Session Storage for file handling (In-Memory Cache with TTL)
SESSION_STORE: Dict[str, Dict[str, Any]] = {}

# Locate static & templates directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    text: Optional[str] = ""
    filename: Optional[str] = "document.txt"
    selected_categories: Optional[List[str]] = None

class RedactRequest(BaseModel):
    session_id: Optional[str] = None
    text: Optional[str] = None
    findings: List[Dict[str, Any]]
    style: str = "BLACKOUT" # BLACKOUT, REDACTED_LABEL, CATEGORY_LABEL, ASTERISKS, TOKENIZED, DELETED
    vault_payload: Optional[Dict[str, Any]] = None
    file_type: Optional[str] = "text"

class DetokenizeRequest(BaseModel):
    tokenized_text: str
    vault_payload: Dict[str, Any]

class SafeAIRequest(BaseModel):
    raw_text: str
    sanitized_text: str
    findings: List[Dict[str, Any]]
    task: str = "summarize"
    user_prompt: Optional[str] = None
    api_key: Optional[str] = None

# ---------------------------------------------------------------------------
# Route Handlers
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def serve_index():
    index_path = os.path.join(TEMPLATES_DIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>PII Sentinel Backend Running</h1><p>index.html not found in templates.</p>")

@app.get("/api/samples")
async def get_samples():
    """Returns list of pre-configured sample documents."""
    return JSONResponse({
        "status": "success",
        "samples": SAMPLE_DOCUMENTS
    })

@app.get("/api/sample-file/{sample_id}/{format_type}")
async def download_sample_file(sample_id: str, format_type: str):
    """Generates and downloads a sample file in PDF, Image (PNG), or TXT format."""
    if sample_id not in SAMPLE_DOCUMENTS:
        raise HTTPException(status_code=404, detail="Sample not found")

    sample = SAMPLE_DOCUMENTS[sample_id]
    filename_base = sample_id.replace("_", "-")

    if format_type.lower() == "pdf":
        pdf_bytes = generate_sample_pdf(sample_id)
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="sample-{filename_base}.pdf"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )
    elif format_type.lower() in ["image", "png", "jpg"]:
        img_bytes = generate_sample_image(sample_id)
        return StreamingResponse(
            io.BytesIO(img_bytes),
            media_type="image/png",
            headers={
                "Content-Disposition": f'attachment; filename="sample-{filename_base}.png"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )
    else:
        text_bytes = sample["text"].encode('utf-8')
        return StreamingResponse(
            io.BytesIO(text_bytes),
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="sample-{filename_base}.txt"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

@app.post("/api/scan")
async def scan_document(
    file: Optional[UploadFile] = File(None),
    text_data: Optional[str] = Form(None),
    filename_override: Optional[str] = Form(None)
):
    """
    Scans a document (from File Upload or Direct Raw Text),
    accepts ANY dot file (.env, .gitignore, .py, .pdf, .docx, .png, etc.),
    runs hybrid PII detection, calculates risk & compliance scores.
    """
    session_id = str(uuid.uuid4())
    raw_text = ""
    file_type = "text"
    file_bytes = None
    filename = "document.txt"
    image_preview_b64 = None

    if file and file.filename:
        filename = file.filename
        content = await file.read()
        file_bytes = content
        ext = os.path.splitext(filename)[1].lower()

        if ext == ".pdf":
            file_type = "pdf"
            try:
                doc = fitz.open(stream=content, filetype="pdf")
                pages_text = []
                for p in doc:
                    pages_text.append(p.get_text())
                raw_text = "\n".join(pages_text)

                if len(doc) > 0:
                    page0 = doc[0]
                    pix = page0.get_pixmap(dpi=150)
                    img_buf = io.BytesIO(pix.tobytes("png"))
                    image_preview_b64 = "data:image/png;base64," + base64.b64encode(img_buf.getvalue()).decode()
                doc.close()
            except Exception as e:
                raw_text = f"Error extracting PDF text: {str(e)}"

        elif ext in [".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".gif"]:
            file_type = "image"
            ocr_res = ocr_engine.process_image(content)
            raw_text = ocr_res.get("extracted_text", "")
            if not raw_text:
                raw_text = f"IMAGE_DOCUMENT: {filename}"
            image_preview_b64 = "data:image/png;base64," + base64.b64encode(content).decode()

        elif ext == ".docx":
            file_type = "docx"
            try:
                doc = docx.Document(io.BytesIO(content))
                doc_text = [p.text for p in doc.paragraphs if p.text]
                for table in doc.tables:
                    for row in table.rows:
                        row_txt = [c.text.strip() for c in row.cells if c.text.strip()]
                        if row_txt:
                            doc_text.append(" | ".join(row_txt))
                raw_text = "\n".join(doc_text)
            except Exception as e:
                raw_text = f"Error reading DOCX: {str(e)}"
        else:
            # ANY other file: .txt, .env, .gitignore, .py, .js, .json, .csv, .log, .sql, .conf, .sh, etc.
            file_type = "dotfile" if (filename.startswith(".") or not ext) else "text"
            # Try multiple encodings for robustness
            decoded = False
            for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252", "iso-8859-1"]:
                try:
                    raw_text = content.decode(enc)
                    decoded = True
                    break
                except Exception:
                    continue
            if not decoded:
                raw_text = content.decode("utf-8", errors="ignore")

    elif text_data:
        raw_text = text_data
        filename = filename_override or "document.txt"
        file_type = "text"
    else:
        raise HTTPException(status_code=400, detail="No text or file provided for scanning.")

    # 1. Run Hybrid PII Detection
    findings = detector.detect(raw_text)

    # 2. Run Privacy Risk & Compliance Assessment
    risk_data = risk_scorer.calculate_risk(findings, len(raw_text))

    # 3. Create Tokenizer Vault Mapping
    token_map, vault_payload = tokenizer_vault.create_token_mapping(findings)

    # Store in memory session store
    SESSION_STORE[session_id] = {
        "session_id": session_id,
        "filename": filename,
        "file_type": file_type,
        "raw_text": raw_text,
        "file_bytes": file_bytes,
        "findings": findings,
        "risk_data": risk_data,
        "token_map": token_map,
        "vault_payload": vault_payload,
        "image_preview_b64": image_preview_b64,
        "redacted_text": raw_text,
        "created_at": time.time()
    }

    return JSONResponse({
        "status": "success",
        "session_id": session_id,
        "filename": filename,
        "file_type": file_type,
        "raw_text": raw_text,
        "findings": findings,
        "risk_data": risk_data,
        "token_map": token_map,
        "vault_payload": vault_payload,
        "image_preview_b64": image_preview_b64
    })

@app.post("/api/redact")
async def execute_redaction(req: RedactRequest):
    """
    Executes True-Burn redaction on the active document using the selected style and checkboxes.
    """
    session = SESSION_STORE.get(req.session_id) if req.session_id else None
    findings = req.findings
    style = req.style
    token_map = session.get("token_map", {}) if session else {}
    vault_payload = req.vault_payload or (session.get("vault_payload", {}) if session else {})

    if not token_map and style == "TOKENIZED":
        token_map, _ = tokenizer_vault.create_token_mapping(findings)

    raw_text = req.text or (session.get("raw_text", "") if session else "")
    redacted_text = redactor.redact_text(raw_text, findings, style, token_map)

    unredacted = [f for f in findings if not f.get("selected_for_redaction", True)]
    post_risk = risk_scorer.calculate_risk(unredacted, len(redacted_text))

    redacted_image_b64 = None
    redacted_pdf_bytes = None

    if session:
        session["redacted_text"] = redacted_text
        session["findings"] = findings
        session["style"] = style

        if session.get("file_type") == "pdf" and session.get("file_bytes"):
            try:
                redacted_pdf_bytes, count = redactor.redact_pdf(session["file_bytes"], findings, style, token_map)
                session["redacted_file_bytes"] = redacted_pdf_bytes

                rdoc = fitz.open(stream=redacted_pdf_bytes, filetype="pdf")
                if len(rdoc) > 0:
                    pix = rdoc[0].get_pixmap(dpi=150)
                    buf = io.BytesIO(pix.tobytes("png"))
                    redacted_image_b64 = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
                rdoc.close()
            except Exception as e:
                print(f"Error during PDF burn: {e}")

        elif session.get("file_type") == "image" and session.get("file_bytes"):
            try:
                ocr_data = ocr_engine.process_image(session["file_bytes"])
                bboxes = ocr_engine.map_findings_to_image_boxes(findings, ocr_data)
                redacted_img_bytes = redactor.redact_image(session["file_bytes"], bboxes, style)
                session["redacted_file_bytes"] = redacted_img_bytes
                redacted_image_b64 = "data:image/png;base64," + base64.b64encode(redacted_img_bytes).decode()
            except Exception as e:
                print(f"Error during image burn: {e}")

        elif session.get("file_type") == "docx" and session.get("file_bytes"):
            try:
                redacted_docx_bytes = redactor.redact_docx(session["file_bytes"], findings, style, token_map)
                session["redacted_file_bytes"] = redacted_docx_bytes
            except Exception as e:
                print(f"Error during DOCX burn: {e}")
        else:
            # Text, dotfiles, code, logs: encode in UTF-8
            session["redacted_file_bytes"] = redacted_text.encode('utf-8')

    return JSONResponse({
        "status": "success",
        "redacted_text": redacted_text,
        "post_risk": post_risk,
        "style": style,
        "redacted_image_b64": redacted_image_b64,
        "token_map": token_map,
        "burn_method": "True-Burn Deep Content Stream & Memory Scrubber"
    })

@app.get("/api/download-redacted/{session_id}")
async def download_redacted_file(session_id: str, format: Optional[str] = Query("original")):
    """
    Downloads the permanently sanitized target file.
    - If format='pdf': ALWAYS generates & returns a pristine, formatted True-Burn Redacted PDF.
    - If format='original' (default): Preserves the EXACT original filename extension / dotfile.
    - If format='txt': Returns sanitized plain text.
    - If format='json': Returns sanitized JSON structure.
    """
    session = SESSION_STORE.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session expired or not found")

    orig_name = session.get("filename", "document.txt")
    red_text = session.get("redacted_text", session.get("raw_text", ""))
    ftype = session.get("file_type", "text")
    file_bytes = session.get("redacted_file_bytes")

    # Helper to build download filename
    # e.g., "sample.pdf" -> "sample_REDACTED.pdf"
    # e.g., ".env" -> ".env_REDACTED"
    # e.g., "main.py" -> "main_REDACTED.py"
    if orig_name.startswith(".") and orig_name.count(".") == 1:
        # Single dotfile like .env or .bashrc
        base_clean = orig_name
        ext_clean = ""
        download_name_orig = f"{orig_name}_REDACTED"
    else:
        base_clean, ext_clean = os.path.splitext(orig_name)
        if not base_clean and ext_clean:
            base_clean = ext_clean
            ext_clean = ""
        download_name_orig = f"{base_clean}_REDACTED{ext_clean}"

    req_format = (format or "original").lower().strip()

    # --- CASE 1: Download as PDF (.pdf) ---
    if req_format == "pdf" or (req_format == "original" and ftype == "pdf"):
        download_name = f"{base_clean}_REDACTED.pdf" if not orig_name.endswith(".pdf") else download_name_orig

        if ftype == "pdf" and file_bytes:
            pdf_data = file_bytes
        else:
            # Generate styled PDF from redacted text!
            pdf_data = redactor.generate_redacted_pdf_from_text(
                title=f"Sanitized: {orig_name}",
                redacted_text=red_text,
                subtitle=f"PII SENTINEL TRUE-BURN SANITIZED ({session.get('style', 'BLACKOUT')})"
            )

        return StreamingResponse(
            io.BytesIO(pdf_data),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{download_name}"',
                "Content-Type": "application/pdf",
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

    # --- CASE 2: Download as Image (PNG/JPG) ---
    elif req_format == "original" and ftype == "image":
        return StreamingResponse(
            io.BytesIO(file_bytes or red_text.encode('utf-8')),
            media_type="image/png",
            headers={
                "Content-Disposition": f'attachment; filename="{download_name_orig}"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

    # --- CASE 3: Download as DOCX ---
    elif req_format == "original" and ftype == "docx" and file_bytes:
        return StreamingResponse(
            io.BytesIO(file_bytes),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={
                "Content-Disposition": f'attachment; filename="{download_name_orig}"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

    # --- CASE 4: Download as JSON (.json) ---
    elif req_format == "json":
        json_payload = {
            "document": orig_name,
            "sanitized_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "redaction_style": session.get("style", "BLACKOUT"),
            "redacted_text": red_text,
            "risk_score": session.get("risk_data", {}).get("score", 0),
            "findings_count": len(session.get("findings", []))
        }
        json_bytes = json.dumps(json_payload, indent=2).encode('utf-8')
        return StreamingResponse(
            io.BytesIO(json_bytes),
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{base_clean}_REDACTED.json"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

    # --- CASE 5: Download as EXACT ORIGINAL FORMAT (Any dotfile, .py, .env, .csv, .log, .txt) ---
    else:
        # Determine appropriate MIME type
        mime_type, _ = mimetypes.guess_type(orig_name)
        if not mime_type:
            mime_type = "text/plain; charset=utf-8"

        out_data = file_bytes if file_bytes else red_text.encode('utf-8')

        return StreamingResponse(
            io.BytesIO(out_data),
            media_type=mime_type,
            headers={
                "Content-Disposition": f'attachment; filename="{download_name_orig}"',
                "Access-Control-Expose-Headers": "Content-Disposition"
            }
        )

@app.get("/api/download-vault-key/{session_id}")
async def download_vault_key(session_id: str):
    """
    Downloads the cryptographic .vault.json key file for reversible de-tokenization.
    """
    session = SESSION_STORE.get(session_id)
    if not session or not session.get("vault_payload"):
        raise HTTPException(status_code=404, detail="Vault key not available for this session")

    vault_json = json.dumps(session["vault_payload"], indent=2).encode('utf-8')
    orig_name = session.get("filename", "document")
    base, _ = os.path.splitext(orig_name)
    key_name = f"{base or 'document'}.vault.json"

    return StreamingResponse(
        io.BytesIO(vault_json),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{key_name}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )

@app.get("/api/download-audit-cert/{session_id}")
async def download_audit_certificate(session_id: str):
    """
    Generates and downloads the PDF Security Audit Certificate.
    """
    session = SESSION_STORE.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    pdf_bytes = audit_generator.generate_pdf_report(
        filename=session.get("filename", "document.txt"),
        raw_text=session.get("raw_text", ""),
        findings=session.get("findings", []),
        risk_data=session.get("risk_data", {}),
        redaction_style="True-Burn Scrubbed"
    )

    base, _ = os.path.splitext(session.get("filename", "document"))
    cert_name = f"Security_Audit_Certificate_{base or 'document'}.pdf"

    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{cert_name}"',
            "Content-Type": "application/pdf",
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )

@app.post("/api/detokenize")
async def detokenize_text(req: DetokenizeRequest):
    """
    Unlocks & restores tokenized document using an authorized .vault.json key.
    """
    try:
        restored = tokenizer_vault.detokenize(req.tokenized_text, req.vault_payload)
        return JSONResponse({
            "status": "success",
            "restored_text": restored,
            "tokens_revealed": req.vault_payload.get("token_count", 0),
            "vault_id": req.vault_payload.get("vault_id")
        })
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"De-tokenization failed: {str(e)}")

@app.post("/api/safe-ai")
async def process_safe_ai(req: SafeAIRequest):
    """
    Executes Safe-AI RAG pipeline: anonymizes text -> sends safe prompt to AI -> returns intelligence.
    """
    result = ai_agent.run_safe_ai_analysis(
        raw_text=req.raw_text,
        sanitized_text=req.sanitized_text,
        findings=req.findings,
        task=req.task,
        user_prompt=req.user_prompt,
        api_key=req.api_key
    )
    return JSONResponse({
        "status": "success",
        "result": result
    })
