"""
PII Sentinel - Pre-Loaded Demo Samples & Sample Generator
Generates realistic Text, PDF, and Image samples for live demonstrations.
"""

import io
import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from PIL import Image, ImageDraw

SAMPLE_DOCUMENTS = {
    "aadhaar_kyc": {
        "id": "aadhaar_kyc",
        "title": "🪪 Aadhaar & KYC Application Form",
        "category": "Identity & Government",
        "description": "Standard Indian KYC document containing Aadhaar, PAN, Name, DOB, Phone, and Address.",
        "text": """GOVERNMENT OF INDIA - UNIQUE IDENTIFICATION AUTHORITY (UIDAI)
ENROLMENT / UPDATE ACKNOWLEDGEMENT RECEIPT

Applicant Details:
Full Name: Rahul Sharma
Father's Name: Suresh Sharma
Date of Birth: 24/10/2006
Gender: Male
Mobile: +91 9876543210
Email: rahul@gmail.com

Identification Numbers:
Aadhaar Number: 3675 9834 6016
PAN Number: ABCDE1234F
Voter ID: WBG1234567

Residential Address:
Flat No 402, Shanti Heights, 12 MG Road, Kothrud, Pune, Maharashtra - 411038

Authorized Signatory: Dr. Rajesh Mehta
Registration Center: Pune UIDAI Enrolment Hub #9821
Generated Timestamp: 2026-08-22 09:30:00 IST"""
    },

    "resume_cv": {
        "id": "resume_cv",
        "title": "📑 Software Engineer Resume / CV",
        "category": "Employment & Contact",
        "description": "Professional tech resume with contact details, address, educational background, and references.",
        "text": """CURRICULUM VITAE

PRIYA NAIR
Senior Full Stack Engineer
Email: priya.nair@techglobal.io
Mobile: +91 9812345678
LinkedIn: linkedin.com/in/priyanair
Address: Plot 24, Green Glen Layout, Bellandur, Bangalore, Karnataka - 560103

PROFESSIONAL SUMMARY
Dynamic software engineer with 6+ years designing scalable cloud-native architectures.
Currently leading backend infrastructure at Acme Global Systems.

PROFESSIONAL EXPERIENCE
Senior Software Engineer | Acme Global Systems (Bangalore)
- Designed real-time microservices handling 20,000+ RPS.
- Mentored junior engineers and managed cross-functional sprint goals.

EDUCATION
B.Tech in Computer Science | Pune Institute of Computer Technology
DOB: 15/07/1998

REFERENCES
Mr. Vikram Malhotra (VP of Engineering, Acme Global)
Contact: +91 9871122334 | vikram.m@acmeglobal.com"""
    },

    "bank_invoice": {
        "id": "bank_invoice",
        "title": "💳 Bank Statement & Tax Invoice",
        "category": "Financial & Banking",
        "description": "Commercial bank statement with Account numbers, IFSC, UPI ID, Card numbers, and GSTIN.",
        "text": """STATE BANK OF INDIA - ACCOUNT STATEMENT & TAX INVOICE
Branch: Connaught Place, New Delhi (IFSC: SBIN0000691)

Account Holder Details:
Account Holder: Vikram Malhotra
Account Number: 30894512903
Account Type: Savings Account
Customer ID: CIF9832104

Linked Payment Instruments:
Credit Card: 4532-0150-0000-0008
Cardholder Name: Vikram Malhotra
UPI ID: vikram.malhotra@okhdfcbank
Registered Phone: +91 9845012345
Billing Email: vikram.malhotra@fintech.co.in

Tax Compliance:
GSTIN: 07AAAAA0000A1Z5
PAN Number: BKUPM4321K
Billing Address: 54 Barakhamba Road, Connaught Place, New Delhi - 110001"""
    },

    "medical_record": {
        "id": "medical_record",
        "title": "🏥 Medical Health Record & Prescription",
        "category": "Healthcare & PHI",
        "description": "Patient hospital case sheet containing medical diagnosis, blood group, patient name, and doctor notes.",
        "text": """APOLLO HOSPITALS - PATIENT HEALTH & CLINICAL SUMMARY
Department of Internal Medicine

Patient Name: Amit Joshi
Age / Gender: 42 Yrs / Male
DOB: 12/03/1984
Blood Group: O+ve
Contact Number: +91 9765432109
Emergency Contact: Mrs. Sneha Joshi (+91 9765432110)
Residential Address: 18 Park Avenue, Koregaon Park, Pune, Maharashtra - 411001

CLINICAL DIAGNOSIS & PRESCRIPTION:
Attending Physician: Dr. Sunita Kulkarni (Reg No: MH-98214)
Diagnosis: Type 2 Diabetes Mellitus with Mild Hypertension
Prescribed Medication: Metformin 500mg BD, Telmisartan 40mg OD
Allergies: Penicillin allergy noted.

Patient Hospital ID: AP-PUN-2026-8812"""
    },

    "server_log": {
        "id": "server_log",
        "title": "🖥️ Cyber Security Server Access Log",
        "category": "Technical & Network",
        "description": "Security audit log with IPv4/IPv6 addresses, MAC addresses, and admin user credentials.",
        "text": """[2026-08-22 08:15:22] AUTH_SUCCESS: user='admin@datacenter.internal' from host='192.168.1.105' (MAC: 00:1A:2B:3C:4D:5E)
[2026-08-22 08:16:04] SSH_LOGIN: root logged in from remote IP 203.0.113.45 via port 22
[2026-08-22 08:17:11] DB_QUERY: user='developer_rahul@acme.org' accessed customer table from 10.0.4.52
[2026-08-22 08:18:49] API_REQUEST: client_ip='172.16.254.1' token='Bearer eyJhbGciOiJIUzI1NiIsIn...' endpoint='/v1/users/export'
[2026-08-22 08:19:30] SECURITY_ALERT: Multiple failed attempts from 198.51.100.78 (MAC: A1-B2-C3-D4-E5-F6) targeting user='finance_mgr@acme.org'"""
    },

    "indirect_pii": {
        "id": "indirect_pii",
        "title": "🕵️ Indirect & Contextual PII Challenge",
        "category": "Quasi-Identifiers & Context",
        "description": "Complex contextual descriptions and quasi-identifiers that bypass basic regex.",
        "text": """CONFIDENTIAL INTERNAL INCIDENT REPORT
Organization: Global Quantum Technologies Europe

Incident Description:
During the Q3 executive summit, a critical data handling irregularity was observed.
The incident involves the only employee in the Paris office who drives a red Tesla and serves as Head of Quantum Hardware.
This individual reported directly to Dr. Rajesh Mehta at the Berlin briefing on 14/08/2026.

Associated Subject Details:
Employee ID: EMP-89421
Primary Badge ID: BDG-PAR-009
Office Location: 45 Boulevard Saint-Germain, 75005 Paris, France
Personal Email: confidential.lead77@protonmail.com"""
    }
}

def generate_sample_pdf(sample_key: str = "aadhaar_kyc") -> bytes:
    """Generates a styled PDF document from sample text."""
    sample = SAMPLE_DOCUMENTS.get(sample_key, SAMPLE_DOCUMENTS["aadhaar_kyc"])
    text = sample["text"]
    title = sample["title"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=16,
        leading=20,
        textColor=colors.HexColor('#1E293B'),
        spaceAfter=12
    )

    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#334155'),
        spaceAfter=8
    )

    story = [
        Paragraph(f"<b>{title}</b>", title_style),
        Paragraph("<font color='#64748B'>CONFIDENTIAL DOCUMENT - PII SENTINEL DEMO FILE</font>", body_style),
        Spacer(1, 10)
    ]

    for line in text.splitlines():
        if line.strip():
            if line.endswith(":") or "Details" in line or "GOVERNMENT" in line or "CURRICULUM" in line:
                story.append(Paragraph(f"<b>{line}</b>", ParagraphStyle('H2', parent=body_style, fontSize=11, leading=15, textColor=colors.HexColor('#0F172A'))))
            else:
                story.append(Paragraph(line, body_style))
        else:
            story.append(Spacer(1, 6))

    doc.build(story)
    return buf.getvalue()

def generate_sample_image(sample_key: str = "aadhaar_kyc") -> bytes:
    """Generates a visual document card image for OCR testing."""
    sample = SAMPLE_DOCUMENTS.get(sample_key, SAMPLE_DOCUMENTS["aadhaar_kyc"])
    text = sample["text"]
    title = sample["title"]

    img = Image.new("RGB", (800, 700), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)

    draw.rectangle([20, 20, 780, 80], fill=(30, 41, 59))
    draw.rectangle([20, 80, 780, 680], fill=(255, 255, 255), outline=(226, 232, 240), width=2)

    draw.text((40, 35), "PII SENTINEL DEMO CARD", fill=(255, 255, 255))
    draw.text((40, 55), title, fill=(148, 163, 184))

    y = 100
    for line in text.splitlines()[:20]:
        if line.strip():
            draw.text((40, y), line, fill=(30, 41, 59))
            y += 26
        else:
            y += 10

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
