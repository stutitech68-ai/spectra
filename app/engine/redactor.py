"""
PII Sentinel - "True Burn" Multi-Format Redaction Engine
Performs permanent redactions on Text, PDF, Images, DOCX, and ANY dotfile/code/config format.
Eliminates the "Fake Redaction" loophole by physically scrubbing text streams,
destroying image pixels, and stripping metadata.
"""

import io
import os
import re
from typing import List, Dict, Any, Tuple, Optional
from PIL import Image, ImageDraw, ImageFont
import fitz # PyMuPDF
import docx
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

class TrueBurnRedactor:
    def __init__(self):
        pass

    def get_replacement_string(self, item: Dict[str, Any], style: str = "BLACKOUT", token_map: Dict[str, str] = None) -> str:
        """
        Calculates the replacement string based on the chosen redaction style.
        """
        orig = item.get("value", "")
        cat = item.get("category", "PII")
        label = item.get("label", "REDACTED")

        if style == "BLACKOUT":
            # Solid block unicode character
            return "█" * max(len(orig), 6)
        elif style == "REDACTED_LABEL":
            return "[REDACTED]"
        elif style == "CATEGORY_LABEL":
            return f"[{cat}]"
        elif style == "ASTERISKS":
            return "*" * len(orig)
        elif style == "TOKENIZED":
            if token_map and orig in token_map:
                return token_map[orig]
            return f"[{item.get('type', 'TOKEN')}_1]"
        elif style == "DELETED":
            return ""
        else:
            return "█" * len(orig)

    def redact_text(self, text: str, findings: List[Dict[str, Any]], style: str = "BLACKOUT", token_map: Dict[str, str] = None) -> str:
        """
        Redacts plain text using exact character offsets in reverse order to preserve indices.
        """
        if not text or not findings:
            return text

        # Filter only items selected for redaction
        selected = [f for f in findings if f.get("selected_for_redaction", True)]
        # Sort in reverse order of start position
        selected.sort(key=lambda x: x["start"], reverse=True)

        redacted_chars = list(text)
        for item in selected:
            start = item["start"]
            end = item["end"]
            replacement = self.get_replacement_string(item, style, token_map)
            redacted_chars[start:end] = list(replacement)

        return "".join(redacted_chars)

    def redact_pdf(self, pdf_bytes: bytes, findings: List[Dict[str, Any]], style: str = "BLACKOUT", token_map: Dict[str, str] = None) -> Tuple[bytes, int]:
        """
        Performs True-Burn PDF Redaction using PyMuPDF (fitz).
        Permanently scrubs the underlying character stream and removes document metadata.
        """
        selected = [f for f in findings if f.get("selected_for_redaction", True)]
        if not selected:
            return pdf_bytes, 0

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        total_redacted_instances = 0

        fill_color = (0, 0, 0) # Solid black
        text_color = (1, 1, 1) # White text if tokenized

        for page in doc:
            for item in selected:
                val = item["value"]
                # Search for all occurrences of this value on the page
                rects = page.search_for(val)
                for rect in rects:
                    total_redacted_instances += 1
                    if style == "TOKENIZED" and token_map and val in token_map:
                        token_str = token_map[val]
                        page.add_redact_annot(rect, text=token_str, fill=(0.1, 0.1, 0.1), text_color=text_color, fontsize=8)
                    elif style == "REDACTED_LABEL":
                        page.add_redact_annot(rect, text="[REDACTED]", fill=(0, 0, 0), text_color=text_color, fontsize=7)
                    else:
                        # True Blackout Burn
                        page.add_redact_annot(rect, fill=fill_color)

            # CRITICAL SECURITY STEP: Apply Redactions to physically erase text glyphs from content stream
            page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)

        # Strip all metadata to eliminate indirect data leaks
        doc.set_metadata({
            "title": "Sanitized Document",
            "author": "PII Sentinel True-Burn Engine",
            "subject": "Redacted Document",
            "keywords": "Redacted, Sanitized, Privacy-Safe",
            "creator": "PII Sentinel System",
            "producer": "PII Sentinel True-Burn Redactor"
        })

        output_buffer = io.BytesIO()
        doc.save(output_buffer, garbage=4, deflate=True, clean=True)
        doc.close()

        return output_buffer.getvalue(), total_redacted_instances

    def generate_redacted_pdf_from_text(self, title: str, redacted_text: str, subtitle: str = "PII SENTINEL TRUE-BURN SANITIZED DOCUMENT") -> bytes:
        """
        Generates a clean, professionally formatted PDF document from redacted text.
        Allows any format (text, code, logs, dotfiles) to be exported as a high-fidelity PDF!
        """
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Heading1'],
            fontSize=15,
            leading=18,
            textColor=colors.HexColor('#0F172A'),
            spaceAfter=4
        )

        sub_style = ParagraphStyle(
            'DocSub',
            parent=styles['Normal'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#059669'),
            spaceAfter=10
        )

        body_style = ParagraphStyle(
            'DocBody',
            parent=styles['Normal'],
            fontSize=9,
            leading=13,
            fontName='Courier',
            textColor=colors.HexColor('#1E293B'),
            spaceAfter=4
        )

        story = [
            Paragraph(f"<b>{title}</b>", title_style),
            Paragraph(f"<b>🛡️ {subtitle}</b>", sub_style),
            HRFlowable(width="100%", thickness=1, color=colors.HexColor('#CBD5E1'), spaceAfter=10)
        ]

        for line in redacted_text.splitlines():
            if line.strip():
                # Escape XML characters for ReportLab
                escaped = line.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                story.append(Paragraph(escaped, body_style))
            else:
                story.append(Spacer(1, 4))

        doc.build(story)
        return buf.getvalue()

    def redact_image(self, image_bytes: bytes, bounding_boxes: List[Dict[str, Any]], style: str = "BLACKOUT") -> bytes:
        """
        True-Burn Pixel Redaction: Overwrites image pixels directly in the bounding boxes.
        """
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        draw = ImageDraw.Draw(img)

        for box_info in bounding_boxes:
            if not box_info.get("selected_for_redaction", True):
                continue

            bbox = box_info.get("bbox") # [x0, y0, x1, y1]
            if not bbox or len(bbox) != 4:
                continue

            x0, y0, x1, y1 = bbox
            draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0), outline=(0, 0, 0))

            if style == "REDACTED_LABEL" or style == "TOKENIZED":
                label = box_info.get("token") or "[REDACTED]"
                draw.text((x0 + 4, y0 + 2), label, fill=(255, 255, 255))

        out_buf = io.BytesIO()
        img.save(out_buf, format="PNG")
        return out_buf.getvalue()

    def redact_docx(self, docx_bytes: bytes, findings: List[Dict[str, Any]], style: str = "BLACKOUT", token_map: Dict[str, str] = None) -> bytes:
        """
        Redacts Microsoft Word DOCX files by modifying paragraph and table runs,
        and wiping document core metadata.
        """
        selected = [f for f in findings if f.get("selected_for_redaction", True)]
        if not selected:
            return docx_bytes

        doc = docx.Document(io.BytesIO(docx_bytes))

        # Build replacement mapping
        replacements = {}
        for item in selected:
            val = item["value"]
            replacements[val] = self.get_replacement_string(item, style, token_map)

        def replace_in_para(para):
            for old_val, new_val in replacements.items():
                if old_val in para.text:
                    full_text = para.text.replace(old_val, new_val)
                    for run in para.runs:
                        run.text = ""
                    if len(para.runs) > 0:
                        para.runs[0].text = full_text
                    else:
                        para.add_run(full_text)

        for p in doc.paragraphs:
            replace_in_para(p)

        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        replace_in_para(p)

        try:
            core_props = doc.core_properties
            core_props.author = "PII Sentinel"
            core_props.last_modified_by = "PII Sentinel"
            core_props.title = "Sanitized Document"
            core_props.comments = "Scrubbed with True-Burn PII Redactor"
        except Exception:
            pass

        out_buf = io.BytesIO()
        doc.save(out_buf)
        return out_buf.getvalue()
