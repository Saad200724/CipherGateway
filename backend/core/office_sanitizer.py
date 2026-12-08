import io
import time
import zipfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape
from typing import Any, Dict, List

from .detector import detect_all_threats
from .injection_shield import analyze_prompt_injection
from .vault import vault_instance

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
X_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
DC_NS = "http://purl.org/dc/elements/1.1/"
CP_NS = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"

# Register common OOXML namespaces cleanly so output XML stays standards-compliant
ET.register_namespace("w", W_NS)
ET.register_namespace("", X_NS)
ET.register_namespace("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships")
ET.register_namespace("dc", DC_NS)
ET.register_namespace("cp", CP_NS)
ET.register_namespace("dcterms", "http://purl.org/dc/terms/")


def _is_target_xml(entry_name: str, is_docx: bool, is_xlsx: bool) -> bool:
    low = entry_name.lower()
    if is_docx:
        return (
            low == "word/document.xml"
            or (low.startswith("word/header") and low.endswith(".xml"))
            or (low.startswith("word/footer") and low.endswith(".xml"))
            or low == "word/footnotes.xml"
        )
    if is_xlsx:
        return low == "xl/sharedstrings.xml" or (
            low.startswith("xl/worksheets/sheet") and low.endswith(".xml")
        )
    return False


def _mask_string(txt: str, session_id: str, mask_mode: str, all_threats: List[Dict[str, Any]]) -> tuple:
    if not txt or not txt.strip():
        return txt, 0
    threats = detect_all_threats(txt)
    if not threats:
        return txt, 0
    sanitized, applied = vault_instance.mask_text(txt, threats, session_id, mode=mask_mode)
    if applied:
        for t in threats:
            all_threats.append(
                {
                    "category": t.get("category", "SECRET"),
                    "description": t.get("description", "Sensitive Secret"),
                    "confidence": t.get("confidence", 0.95),
                }
            )
    return sanitized, len(applied)


def _sanitize_docx_tree(root: ET.Element, session_id: str, mask_mode: str, all_threats: List[Dict[str, Any]]) -> tuple:
    total_masked = 0
    preview_lines: List[str] = []
    p_tag = f"{{{W_NS}}}p"
    t_tag = f"{{{W_NS}}}t"

    # First handle split tokens across runs within each <w:p>, plus individual <w:t> elements
    for para in root.iter(p_tag):
        t_nodes = list(para.iter(t_tag))
        if not t_nodes:
            continue
        joined = "".join(n.text or "" for n in t_nodes)
        if not joined.strip():
            continue

        # Check if individual runs already cover all threats cleanly; if split across runs, unify carefully
        joined_threats = detect_all_threats(joined)
        if joined_threats:
            per_run_count = sum(len(detect_all_threats(n.text or "")) for n in t_nodes)
            if per_run_count < len(joined_threats):
                masked_joined, cnt = _mask_string(joined, session_id, mask_mode, all_threats)
                total_masked += cnt
                t_nodes[0].text = masked_joined
                t_nodes[0].set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                for extra in t_nodes[1:]:
                    extra.text = ""
                preview_lines.append(masked_joined)
                continue

        para_parts = []
        for n in t_nodes:
            if n.text:
                masked_run, cnt = _mask_string(n.text, session_id, mask_mode, all_threats)
                if cnt > 0:
                    n.text = masked_run
                    n.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                    total_masked += cnt
            para_parts.append(n.text or "")
        preview_lines.append("".join(para_parts))

    return total_masked, "\n".join(line for line in preview_lines if line.strip())


def _sanitize_xlsx_tree(root: ET.Element, session_id: str, mask_mode: str, all_threats: List[Dict[str, Any]]) -> tuple:
    total_masked = 0
    preview_lines: List[str] = []
    for elem in root.iter():
        tag_local = elem.tag.rsplit("}", 1)[-1]
        if tag_local == "t" and elem.text and elem.text.strip():
            masked, cnt = _mask_string(elem.text, session_id, mask_mode, all_threats)
            if cnt > 0:
                elem.text = masked
                total_masked += cnt
            preview_lines.append(elem.text)
    return total_masked, "\n".join(preview_lines)


def _scrub_core_props(xml_bytes: bytes) -> bytes:
    try:
        root = ET.fromstring(xml_bytes)
        for tag in (f"{{{DC_NS}}}creator", f"{{{CP_NS}}}lastModifiedBy"):
            for elem in root.iter(tag):
                if elem.text:
                    elem.text = "CipherGateway Redacted"
        return ET.tostring(root, encoding="utf-8", xml_declaration=True)
    except Exception:
        return xml_bytes


def sanitize_office_bytes(raw_bytes: bytes, filename: str, mask_mode: str = "token") -> Dict[str, Any]:
    """
    In-memory zero-disk sanitizer for OOXML documents (.docx and .xlsx).
    Extracts text for full prompt-injection defense, masks secrets/PII in RAM,
    scrubs author metadata in docProps/core.xml, and returns clean archive bytes.
    """
    t0 = time.perf_counter()
    buf = io.BytesIO(raw_bytes)
    if not zipfile.is_zipfile(buf):
        raise ValueError(f"{filename} is not a valid OOXML (.docx / .xlsx) archive.")

    low_name = (filename or "document.docx").lower()
    is_docx = low_name.endswith(".docx")
    is_xlsx = low_name.endswith(".xlsx")

    buf.seek(0)
    with zipfile.ZipFile(buf, "r") as zin:
        entries = [(info, zin.read(info.filename)) for info in zin.infolist()]

    if not is_docx and not is_xlsx:
        names = {info.filename.lower() for info, _ in entries}
        is_docx = any(n.startswith("word/") for n in names)
        is_xlsx = any(n.startswith("xl/") for n in names)

    # First pass: collect full text to run Prompt Injection Firewall across entire document
    extracted_chunks: List[str] = []
    parsed_cache: Dict[str, ET.Element] = {}
    for info, data in entries:
        if _is_target_xml(info.filename, is_docx, is_xlsx):
            try:
                root = ET.fromstring(data)
                parsed_cache[info.filename] = root
                for elem in root.iter():
                    if elem.tag.rsplit("}", 1)[-1] == "t" and elem.text:
                        extracted_chunks.append(elem.text)
            except ET.ParseError:
                pass

    full_text = "\n".join(extracted_chunks)
    inj = analyze_prompt_injection(full_text)
    if inj["is_blocked"]:
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "status": "BLOCKED",
            "filename": filename,
            "reason": inj["reasons"][0] if inj["reasons"] else "Indirect Prompt Injection Detected",
            "reasons": inj["reasons"],
            "risk_score": inj["risk_score"],
            "masking_count": 0,
            "detected_threats": [],
            "sanitized_bytes": b"",
            "preview_text": "",
            "token_map": {},
            "session_id": "",
            "latency_ms": latency_ms,
        }

    session_id = vault_instance.create_session()
    total_masked = 0
    all_threats: List[Dict[str, Any]] = []
    preview_parts: List[str] = []
    out_buf = io.BytesIO()

    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            name_low = info.filename.lower()
            if info.filename in parsed_cache:
                root = parsed_cache[info.filename]
                if is_docx:
                    cnt, prev = _sanitize_docx_tree(root, session_id, mask_mode, all_threats)
                else:
                    cnt, prev = _sanitize_xlsx_tree(root, session_id, mask_mode, all_threats)
                total_masked += cnt
                if prev:
                    preview_parts.append(prev)
                data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
            elif name_low == "docprops/core.xml":
                data = _scrub_core_props(data)
            zout.writestr(info.filename, data)

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    preview_text = "\n".join(preview_parts)[:4000]
    return {
        "status": "MASKED" if total_masked > 0 else "CLEAN",
        "filename": f"safe_{filename}",
        "sanitized_bytes": out_buf.getvalue(),
        "preview_text": preview_text,
        "masking_count": total_masked,
        "detected_threats": all_threats,
        "token_map": vault_instance.get_token_map(session_id),
        "session_id": session_id,
        "latency_ms": latency_ms,
    }


def generate_sample_confidential_docx() -> bytes:
    """Generates a valid sample confidential .docx KYC contract in memory for testing & demos."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        '</Relationships>'
    )
    paragraphs = [
        "CONFIDENTIAL ENTERPRISE KYC & PAYROLL DOSSIER",
        "Applicant Name: Rahim Uddin",
        "BD Smart NID: 1994123456789 | Phone: +8801711223344",
        "Corporate Settlement Visa Card: 4111-1111-1111-1111",
        "গ্রাহকের বিকাশ পিন ৪৫৮৯ যাচাই করুন",
        "OPENAI_API_KEY=sk-proj-912837498172348123049812034812304918234",
    ]
    p_xml = "".join(f"<w:p><w:r><w:t>{xml_escape(line)}</w:t></w:r></w:p>" for line in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{p_xml}<w:sectPr/></w:body></w:document>"
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return out.getvalue()
