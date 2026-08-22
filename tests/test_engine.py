"""
PII Sentinel - Comprehensive Test Suite
Tests detection, checksum validations, True-Burn redaction, tokenization vault, and PDF scrubbing.
"""

import unittest
import io
import pymupdf as fitz
from app.engine.patterns import validate_verhoeff, validate_luhn
from app.engine.detector import PIIDetector
from app.engine.risk_scorer import RiskScorer
from app.engine.redactor import TrueBurnRedactor
from app.engine.tokenizer import TokenizerVault
from app.engine.audit_report import AuditReportGenerator
from app.samples.sample_data import generate_sample_pdf

class TestPIISentinelEngine(unittest.TestCase):

    def setUp(self):
        self.detector = PIIDetector()
        self.risk_scorer = RiskScorer()
        self.redactor = TrueBurnRedactor()
        self.tokenizer_vault = TokenizerVault()
        self.audit_gen = AuditReportGenerator()

    def test_verhoeff_checksum(self):
        # Known valid Verhoeff 12-digit number
        valid_aadhaar = "3675 9834 6016"
        self.assertTrue(validate_verhoeff(valid_aadhaar))
        self.assertFalse(validate_verhoeff("3675 9834 6017"))

    def test_luhn_checksum(self):
        # Known valid 16-digit Visa card
        valid_visa = "4532 0150 0000 0007"
        self.assertTrue(validate_luhn(valid_visa))
        self.assertFalse(validate_luhn("4532 0150 0000 0008"))

    def test_hybrid_pii_detection(self):
        test_text = """
        Applicant: Rahul Sharma
        Aadhaar Number: 3675 9834 6016
        PAN: ABCDE1234F
        Email: rahul@gmail.com
        Mobile: +91 9876543210
        Attending Doctor: Dr. Rajesh Mehta
        Address: 12 MG Road, Kothrud, Pune - 411038
        """
        findings = self.detector.detect(test_text)
        types_found = [f["type"] for f in findings]

        self.assertIn("AADHAAR", types_found)
        self.assertIn("PAN", types_found)
        self.assertIn("EMAIL", types_found)
        self.assertIn("PHONE", types_found)
        self.assertIn("PERSON_NAME", types_found)

    def test_risk_scoring(self):
        test_text = "Aadhaar: 3675 9834 6016, PAN: ABCDE1234F, Email: test@example.com"
        findings = self.detector.detect(test_text)
        risk = self.risk_scorer.calculate_risk(findings, len(test_text))

        self.assertGreaterEqual(risk["score"], 70)
        self.assertIn(risk["level"], ["CRITICAL", "HIGH"])
        self.assertFalse(risk["compliance"]["dpdp_act_2023"]["compliant"])

    def test_tokenization_vault_roundtrip(self):
        text = "Contact Rahul Sharma at rahul@gmail.com for verification."
        findings = self.detector.detect(text)

        token_map, vault = self.tokenizer_vault.create_token_mapping(findings)
        redacted_text = self.redactor.redact_text(text, findings, style="TOKENIZED", token_map=token_map)

        self.assertNotIn("rahul@gmail.com", redacted_text)
        self.assertIn("[EMAIL_1]", redacted_text)

        # Reversal test
        restored = self.tokenizer_vault.detokenize(redacted_text, vault)
        self.assertIn("rahul@gmail.com", restored)

    def test_pdf_true_burn_redaction(self):
        # Generate sample PDF
        pdf_bytes = generate_sample_pdf("aadhaar_kyc")

        # Open and verify original text is present
        doc_orig = fitz.open(stream=pdf_bytes, filetype="pdf")
        orig_text = doc_orig[0].get_text()
        self.assertIn("Rahul Sharma", orig_text)
        doc_orig.close()

        # Run True-Burn Redaction
        findings = self.detector.detect(orig_text)
        redacted_pdf_bytes, count = self.redactor.redact_pdf(pdf_bytes, findings, style="BLACKOUT")

        # Re-open and verify text is PHYSICALLY GONE from the PDF text stream
        doc_redacted = fitz.open(stream=redacted_pdf_bytes, filetype="pdf")
        redacted_text = doc_redacted[0].get_text()

        self.assertNotIn("Rahul Sharma", redacted_text)
        self.assertNotIn("ABCDE1234F", redacted_text)
        doc_redacted.close()

    def test_audit_certificate_pdf_generation(self):
        text = "Sample test text with email admin@corp.com"
        findings = self.detector.detect(text)
        risk = self.risk_scorer.calculate_risk(findings, len(text))

        cert_bytes = self.audit_gen.generate_pdf_report("sample.txt", text, findings, risk)
        self.assertGreater(len(cert_bytes), 1000)

if __name__ == "__main__":
    unittest.main()
