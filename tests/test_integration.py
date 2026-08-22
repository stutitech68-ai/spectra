"""
PII Sentinel - Comprehensive End-to-End Integration Test Suite
Tests dotfiles (.env, .gitignore), PDF downloads, custom formats, and True-Burn workflows.
"""

import unittest
import io
import pymupdf as fitz
from fastapi.testclient import TestClient
from app.main import app

class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_full_pipeline(self):
        # 1. Index
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)

        # 2. Samples
        res = self.client.get('/api/samples')
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(len(res.json()['samples']), 6)

        # 3. User prompt example
        sample_text = "My name is Rahul Sharma and my email is rahul@gmail.com and Aadhaar is 3675 9834 6016"
        res = self.client.post('/api/scan', data={'text_data': sample_text})
        self.assertEqual(res.status_code, 200)
        scan_json = res.json()
        sid = scan_json['session_id']
        self.assertEqual(len(scan_json['findings']), 3)

        # 4. Redaction [REDACTED]
        res = self.client.post('/api/redact', json={
            'session_id': sid,
            'text': sample_text,
            'findings': scan_json['findings'],
            'style': 'REDACTED_LABEL',
            'vault_payload': scan_json['vault_payload']
        })
        self.assertEqual(res.status_code, 200)
        redact_json = res.json()
        self.assertNotIn("rahul@gmail.com", redact_json['redacted_text'])
        self.assertNotIn("Rahul Sharma", redact_json['redacted_text'])

        # 5. Tokenized Style Redaction
        res_tok = self.client.post('/api/redact', json={
            'session_id': sid,
            'text': sample_text,
            'findings': scan_json['findings'],
            'style': 'TOKENIZED',
            'vault_payload': scan_json['vault_payload']
        })
        self.assertEqual(res_tok.status_code, 200)
        tok_json = res_tok.json()
        self.assertIn("[PERSON", tok_json['redacted_text'])

        # 6. Safe-AI RAG
        res = self.client.post('/api/safe-ai', json={
            'raw_text': sample_text,
            'sanitized_text': tok_json['redacted_text'],
            'findings': scan_json['findings'],
            'task': 'summarize'
        })
        self.assertEqual(res.status_code, 200)
        ai_json = res.json()
        self.assertEqual(ai_json['result']['pii_shielded_count'], 3)

        # 7. Audit Certificate PDF Download
        res = self.client.get('/api/download-audit-cert/' + sid)
        self.assertEqual(res.status_code, 200)
        self.assertGreater(len(res.content), 1000)

        # 8. De-tokenization Reversal
        res_rev = self.client.post('/api/detokenize', json={
            'tokenized_text': tok_json['redacted_text'],
            'vault_payload': scan_json['vault_payload']
        })
        self.assertEqual(res_rev.status_code, 200)
        rev_json = res_rev.json()
        self.assertIn("Rahul Sharma", rev_json['restored_text'])
        self.assertIn("rahul@gmail.com", rev_json['restored_text'])

    def test_dotfile_env_upload_and_same_format_export(self):
        """Test uploading a .env dotfile and downloading in the EXACT same format."""
        env_content = b"""# Production Environment Config
ADMIN_EMAIL=devops@corporate.internal
LEAD_NAME=Rahul Sharma
SUPPORT_PHONE=+91 9876543210
SERVER_IP=192.168.1.100
"""
        # Upload .env file
        res = self.client.post(
            '/api/scan',
            files={'file': ('.env', env_content, 'application/octet-stream')}
        )
        self.assertEqual(res.status_code, 200)
        scan_data = res.json()
        sid = scan_data['session_id']
        self.assertEqual(scan_data['filename'], '.env')
        self.assertGreaterEqual(len(scan_data['findings']), 3)

        # Redact
        res_redact = self.client.post('/api/redact', json={
            'session_id': sid,
            'text': scan_data['raw_text'],
            'findings': scan_data['findings'],
            'style': 'BLACKOUT'
        })
        self.assertEqual(res_redact.status_code, 200)

        # 1. Download in original format (.env_REDACTED)
        res_dl = self.client.get(f'/api/download-redacted/{sid}?format=original')
        self.assertEqual(res_dl.status_code, 200)
        cd_header = res_dl.headers.get("Content-Disposition", "")
        self.assertIn(".env_REDACTED", cd_header)
        self.assertNotIn(b"devops@corporate.internal", res_dl.content)

        # 2. Download as PDF (.pdf)
        res_pdf = self.client.get(f'/api/download-redacted/{sid}?format=pdf')
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf.headers.get("Content-Type"), "application/pdf")
        self.assertTrue(res_pdf.content.startswith(b"%PDF"))

    def test_python_code_dotfile_download(self):
        """Test uploading a script.py and downloading as script_REDACTED.py."""
        py_content = b"""# User processor
user_email = "rahul@gmail.com"
developer_name = "Rahul Sharma"
"""
        res = self.client.post(
            '/api/scan',
            files={'file': ('script.py', py_content, 'text/x-python')}
        )
        self.assertEqual(res.status_code, 200)
        sid = res.json()['session_id']

        # Download in original format
        res_dl = self.client.get(f'/api/download-redacted/{sid}?format=original')
        self.assertEqual(res_dl.status_code, 200)
        self.assertIn("script_REDACTED.py", res_dl.headers.get("Content-Disposition", ""))

if __name__ == '__main__':
    unittest.main()
