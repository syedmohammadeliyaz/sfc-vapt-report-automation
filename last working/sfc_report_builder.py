#!/usr/bin/env python3
"""VAPT Report Builder - standalone, auto-run.

Drop this single file into a folder that contains:

  * exactly one VAPT template .docx (clean - no markers needed)
  * a PoC images folder whose images are named after the vulnerabilities

Then run it (no arguments, no menu):

    python report_builder.py

It asks three things - the new client name, how many vulnerabilities, and the
name of each vulnerability - and does everything else automatically:

  1. Locates the one template .docx beside this script.
  2. Replicates the finding page in section 7 (7.1.1) to the requested count.
  3. Names each finding heading with the vulnerability you typed, so they read
     7.1.1 IDOR, 7.1.2 SQL Injection, ...  (the 7.1.x numbers are Word
     auto-numbering and refresh when the file is opened).
  4. Inserts each vulnerability's PoC screenshots under that finding's
     "Evidence" heading - matched by name, so any number of images per vuln.
  5. Captions every screenshot "Figure 1", "Figure 2", ... across the section.
  6. Re-sequences every Finding ID to VAPT-001, VAPT-002, ...
  7. Replaces the client name everywhere (body, tables, headers, footers, text
     boxes, doc properties) and saves SFC-VAPT-v-<Client>.docx next to the
     template.

------------------------------------------------------------------------------
How the finding page is found (no markers - keyed to the real template)
------------------------------------------------------------------------------
The finding is the heading (level <=3) directly above the "Finding ID: VAPT-..."
line; it runs to the next heading (level <=3) or "Penetration Testing Summary".
Evidence / Impact / Recommendation / Reference are Heading 4, so they stay
inside the finding.  This is why the wrong "Vulnerability Name" entries (the
TOC and the section-4 heading) are never matched.

------------------------------------------------------------------------------
PoC image naming (matched to vulnerabilities by name)
------------------------------------------------------------------------------
An image is assigned to a vulnerability when the vuln name appears in the
image's filename or a parent folder under the PoC dir (case / spaces /
underscores ignored).  When several names match, the longest wins, so
"SQL Injection" beats "SQL".  Examples for vulns IDOR and SQL Injection:

  poc/IDOR_1.png  poc/IDOR_2.png            -> both go to the IDOR finding
  poc/SQL Injection - login.png             -> goes to the SQL Injection finding
  poc/SQLi/01.png  poc/SQLi/02.png          -> folder name matches too

Images sort naturally within a vuln (1, 2, ... 10).  Images that match no name
are reported so you can fix the filename.
"""

from __future__ import annotations

import bisect
import io
import json
import os
import platform
import re
import subprocess
import sys
import time
from copy import deepcopy
from pathlib import Path
from typing import Iterable, Iterator
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
from xml.etree import ElementTree as ET

from lxml import etree

from docx import Document
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches
from docx.table import Table
from docx.text.paragraph import Paragraph


# =============================================================================
# Configuration
# =============================================================================

DEFAULT_OLD_CLIENT = "Majesco Software and Solutions India Private Limited"

# Heading text that marks the finding title in the blank template (the bit we
# overwrite with the real vulnerability name, e.g. "IDOR").
TEMPLATE_VULN_TITLE = "Vulnerability Name"
# Heading 4 inside a finding under which PoC screenshots are placed.
EVIDENCE_LABEL = "Evidence"
# Figure caption prefix; numbers run 1..N across the whole findings section.
FIGURE_LABEL = "Figure"

# Heading 4 labels inside a finding (used to locate the sub-sections).
IMPACT_LABEL = "Impact"
RECOMMENDATION_LABEL = "Recommendation"
REFERENCE_LABEL = "Reference"
# Executive-summary section (1.2) that mirrors each finding's name + evidence.
KEY_FINDINGS_HEADING = "Key Findings Summary"
# Persistent knowledge base (lives next to this script).
KB_FILENAME = "vapt_kb.json"

VAPT_TOKEN_RE = re.compile(r"VAPT-[A-Za-z0-9_]*\d*")

# ---------------------------------------------------------------------------
# OWASP Top 10 2025 mapping.
#
# IMPORTANT - VERIFY THESE.  This environment cannot reach owasp.org and the
# 2025 edition is at the edge of the author's knowledge, so confirm both the
# category titles and the URLs against the official OWASP Top 10 2025 page and
# edit this one dict if anything is off.  code -> (title, reference URL).
# ---------------------------------------------------------------------------
OWASP_TOP10_2025 = {
    "A01": ("Broken Access Control",
            "https://owasp.org/Top10/A01_2025-Broken_Access_Control/"),
    "A02": ("Security Misconfiguration",
            "https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"),
    "A03": ("Software Supply Chain Failures",
            "https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/"),
    "A04": ("Cryptographic Failures",
            "https://owasp.org/Top10/A04_2025-Cryptographic_Failures/"),
    "A05": ("Injection",
            "https://owasp.org/Top10/A05_2025-Injection/"),
    "A06": ("Insecure Design",
            "https://owasp.org/Top10/A06_2025-Insecure_Design/"),
    "A07": ("Authentication Failures",
            "https://owasp.org/Top10/A07_2025-Authentication_Failures/"),
    "A08": ("Software or Data Integrity Failures",
            "https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/"),
    "A09": ("Security Logging & Monitoring Failures",
            "https://owasp.org/Top10/A09_2025-Security_Logging_and_Monitoring_Failures/"),
    "A10": ("Mishandling of Exceptional Conditions",
            "https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/"),
}

# Vulnerability-name -> OWASP code.  First rule whose keyword appears in the
# (normalized) vuln name wins, so list specific categories before general ones.
# Keywords are matched after stripping case / spaces / punctuation.
OWASP_RULES: list[tuple[list[str], str]] = [
    (["sqlinjection", "sqli", "xss", "crosssitescripting", "commandinjection",
      "oscommandinjection", "ldapinjection", "xpathinjection", "ssti",
      "templateinjection", "crlfinjection", "headerinjection",
      "hostheaderinjection", "injection"], "A05"),
    (["securitymisconfiguration", "missingsecurityheader", "securityheader",
      "missingheader", "defaultcredential", "directorylisting", "verboseerror",
      "stacktrace", "clickjacking", "xframeoptions", "corsmisconfiguration",
      "cors", "misconfiguration", "hardening"], "A02"),
    (["brokenaccesscontrol", "idor", "insecuredirectobjectreference",
      "privilegeescalation", "forcedbrowsing", "pathtraversal",
      "directorytraversal", "missingauthorization", "accesscontrol",
      "unauthorizedaccess", "csrf", "crosssiterequestforgery", "ssrf",
      "serversiderequestforgery"], "A01"),
    (["cryptographicfailure", "weakcipher", "weakencryption", "weakhash", "md5",
      "sha1", "cleartext", "plaintext", "sensitivedataexposure",
      "insecuretransport", "weakssl", "weaktls", "ssl", "tls"], "A04"),
    (["softwaresupplychain", "supplychain", "vulnerablecomponent",
      "outdatedcomponent", "outdated", "knownvulnerabilit", "cve", "endoflife",
      "eol", "dependency"], "A03"),
    (["insecuredesign", "businesslogic", "logicflaw", "threatmodel",
      "missingratelimit", "ratelimit"], "A06"),
    (["brokenauthentication", "authenticationfailure", "weakpassword",
      "bruteforce", "sessionfixation", "sessionmanagement", "multifactor",
      "mfa", "2fa", "credentialstuffing", "accountlockout", "weakauthentication",
      "passwordpolicy"], "A07"),
    (["insecuredeserialization", "deserialization", "integrityfailure",
      "unsignedupdate", "cicd", "codeintegrity", "softwareintegrity",
      "dataintegrity"], "A08"),
    (["insufficientlogging", "loggingfailure", "logging", "monitoring",
      "auditlog", "alerting"], "A09"),
    (["mishandlingexceptionalcondition", "exceptionalcondition",
      "impropererrorhandling", "errorhandling", "exceptionhandling",
      "racecondition", "unhandledexception"], "A10"),
]

POC_WIDTH_BODY_INCHES = 5.5
POC_WIDTH_TABLE_INCHES = 4.5

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"}
POC_FOLDER_HINTS = ("poc", "proof", "evidence", "screenshot", "screen", "image", "img")

REPORT_SUBTITLE_RE = re.compile(
    r"Vulnerability\s+assessment\s+and\s+Penetration\s+testing\s+for\s+(.+)",
    re.IGNORECASE,
)


# =============================================================================
# Small helpers
# =============================================================================

def natural_key(text: str) -> list:
    return [int(part) if part.isdigit() else part.lower()
            for part in re.split(r"(\d+)", text)]


def is_image(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in IMAGE_EXTENSIONS


def normalize_spaces(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


# =============================================================================
# Client name replacement (XML-level: body, headers, footers, text boxes, props)
# =============================================================================

NAMESPACES = {
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
    "m": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "o": "urn:schemas-microsoft-com:office:office",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "v": "urn:schemas-microsoft-com:vml",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
}
W = f"{{{NAMESPACES['w']}}}"
A = f"{{{NAMESPACES['a']}}}"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"
TEXT_TAGS = {f"{W}t", f"{A}t"}
PARAGRAPH_TAGS = {f"{W}p", f"{A}p"}


def register_namespaces() -> None:
    for prefix, uri in NAMESPACES.items():
        ET.register_namespace(prefix, uri)


def should_process_xml_part(name: str) -> bool:
    if not name.endswith(".xml"):
        return False
    if name == "[Content_Types].xml":
        return False
    if "/_rels/" in name or name.endswith(".rels"):
        return False
    return name.startswith(("word/", "docProps/", "customXml/"))


def copy_zip_info(info: ZipInfo) -> ZipInfo:
    copied = ZipInfo(info.filename, date_time=info.date_time)
    copied.compress_type = info.compress_type if info.compress_type is not None else ZIP_DEFLATED
    copied.comment = info.comment
    copied.extra = info.extra
    copied.internal_attr = info.internal_attr
    copied.external_attr = info.external_attr
    copied.create_system = info.create_system
    return copied


def iter_xml_paragraphs(root: ET.Element) -> Iterable[ET.Element]:
    for element in root.iter():
        if element.tag in PARAGRAPH_TAGS:
            yield element


def text_elements(scope: ET.Element) -> list[ET.Element]:
    return [element for element in scope.iter() if element.tag in TEXT_TAGS]


def full_text(scope: ET.Element) -> str:
    return "".join((element.text or "") for element in text_elements(scope))


def find_matches(haystack, needle, case_sensitive):
    if not haystack or not needle:
        return []
    if case_sensitive:
        search_haystack, search_needle = haystack, needle
    else:
        search_haystack, search_needle = haystack.casefold(), needle.casefold()
    matches, start = [], 0
    while True:
        index = search_haystack.find(search_needle, start)
        if index == -1:
            break
        matches.append(index)
        start = index + len(search_needle)
    return matches


def locate_start(starts, ends, position):
    for index, end in enumerate(ends):
        if end > position:
            return index, position - starts[index]
    return len(starts) - 1, ends[-1] - starts[-1]


def locate_end(starts, ends, position):
    index = bisect.bisect_left(ends, position)
    if index >= len(ends):
        index = len(ends) - 1
    return index, position - starts[index]


def replace_across_chunks(chunks, old, new, case_sensitive):
    combined = "".join(chunks)
    match_starts = find_matches(combined, old, case_sensitive)
    if not match_starts:
        return chunks, 0
    starts, ends, position = [], [], 0
    for chunk in chunks:
        starts.append(position)
        position += len(chunk)
        ends.append(position)
    if not chunks:
        return chunks, 0
    old_length = len(old)
    updated = list(chunks)
    for match_start in reversed(match_starts):
        match_end = match_start + old_length
        start_index, start_offset = locate_start(starts, ends, match_start)
        end_index, end_offset = locate_end(starts, ends, match_end)
        if start_index == end_index:
            updated[start_index] = (
                updated[start_index][:start_offset] + new + updated[start_index][end_offset:]
            )
            continue
        before = updated[start_index][:start_offset]
        after = updated[end_index][end_offset:]
        updated[start_index] = before + new
        for index in range(start_index + 1, end_index):
            updated[index] = ""
        updated[end_index] = after
    return updated, len(match_starts)


def update_xml_space(element: ET.Element) -> None:
    text = element.text or ""
    if text and (text[0].isspace() or text[-1].isspace()):
        element.set(XML_SPACE, "preserve")


def replace_in_xml_paragraph(paragraph, old, new, case_sensitive):
    elements = text_elements(paragraph)
    if not elements:
        return 0
    chunks = [element.text or "" for element in elements]
    updated_chunks, replacements = replace_across_chunks(chunks, old, new, case_sensitive)
    if replacements == 0:
        return 0
    for element, value in zip(elements, updated_chunks):
        element.text = value
        update_xml_space(element)
    return replacements


def replace_case_insensitive(value, old, new):
    return re.compile(re.escape(old), re.IGNORECASE).subn(new, value)


def replace_in_plain_text_nodes(root, old, new, case_sensitive, protected_ids):
    replacements = 0
    for element in root.iter():
        if id(element) in protected_ids:
            continue
        if element.text:
            if case_sensitive:
                count = element.text.count(old)
                if count:
                    element.text = element.text.replace(old, new)
                    replacements += count
            else:
                element.text, count = replace_case_insensitive(element.text, old, new)
                replacements += count
        if element.tail:
            if case_sensitive:
                count = element.tail.count(old)
                if count:
                    element.tail = element.tail.replace(old, new)
                    replacements += count
            else:
                element.tail, count = replace_case_insensitive(element.tail, old, new)
                replacements += count
    return replacements


def replace_in_xml_bytes(xml_bytes, old, new, case_sensitive):
    # Parse/serialize with lxml (not ElementTree): lxml preserves the original
    # namespace prefixes and mc:Ignorable, so Word does not see the file as
    # corrupt.  ElementTree renames prefixes (w14->ns0, ...) and breaks it.
    try:
        root = etree.fromstring(xml_bytes)
    except etree.XMLSyntaxError:
        return xml_bytes, 0
    protected_ids: set[int] = set()
    replacements = 0
    for paragraph in iter_xml_paragraphs(root):
        replacements += replace_in_xml_paragraph(paragraph, old, new, case_sensitive)
        for element in text_elements(paragraph):
            protected_ids.add(id(element))
    replacements += replace_in_plain_text_nodes(root, old, new, case_sensitive, protected_ids)
    if replacements == 0:
        return xml_bytes, 0
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8",
                          standalone=True), replacements


def extract_paragraph_texts_from_xml(xml_bytes) -> list[str]:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    return [full_text(paragraph) for paragraph in iter_xml_paragraphs(root)]


def detect_existing_client(report_path: Path) -> str | None:
    try:
        with ZipFile(report_path, "r") as docx:
            xml_bytes = docx.read("word/document.xml")
    except Exception:
        return None
    candidates: list[str] = []
    for text in extract_paragraph_texts_from_xml(xml_bytes):
        match = REPORT_SUBTITLE_RE.search(normalize_spaces(text))
        if not match:
            continue
        candidate = match.group(1).strip(" .:-")
        if candidate and len(candidate) <= 160:
            candidates.append(candidate)
    if not candidates:
        return None
    return sorted(candidates, key=len)[0]


def update_client_name(report_path, output_path, old_client, new_client,
                       case_sensitive=True) -> dict[str, int]:
    register_namespaces()
    replacements_by_part: dict[str, int] = {}
    with ZipFile(report_path, "r") as source, ZipFile(output_path, "w") as target:
        for info in source.infolist():
            data = source.read(info.filename)
            replacements = 0
            if should_process_xml_part(info.filename):
                data, replacements = replace_in_xml_bytes(
                    data, old_client, new_client, case_sensitive
                )
            target.writestr(copy_zip_info(info), data)
            if replacements:
                replacements_by_part[info.filename] = replacements
    return replacements_by_part


def unique_output_path(report_path: Path, client_name: str) -> Path:
    safe_name = re.sub(r"[^A-Za-z0-9]+", "_", client_name).strip("_")
    safe_name = safe_name[:45] or "client"
    candidate = report_path.with_name(f"SFC-VAPT-v-{safe_name}.docx")
    if not candidate.exists():
        return candidate
    for number in range(2, 1000):
        candidate = report_path.with_name(f"SFC-VAPT-v-{safe_name}_{number}.docx")
        if not candidate.exists():
            return candidate
    raise RuntimeError("Could not create a unique output filename.")


# =============================================================================
# Document paragraph walking (body + tables, in document order)
# =============================================================================

def _iter_block_paragraphs(parent_elm, doc) -> Iterator[Paragraph]:
    for child in parent_elm.iterchildren():
        if child.tag == qn("w:p"):
            yield Paragraph(child, doc)
        elif child.tag == qn("w:tbl"):
            for row in child.iterchildren(qn("w:tr")):
                for cell in row.iterchildren(qn("w:tc")):
                    yield from _iter_block_paragraphs(cell, doc)


def iter_all_paragraphs(doc) -> Iterator[Paragraph]:
    yield from _iter_block_paragraphs(doc.element.body, doc)


def paragraph_in_table(paragraph: Paragraph) -> bool:
    for ancestor in paragraph._p.iterancestors():
        if ancestor.tag == qn("w:tc"):
            return True
    return False


def element_text(element) -> str:
    return "".join(element.itertext())


# =============================================================================
# Structural finding detection (no markers; keyed to the real template)
# =============================================================================

def heading_level(paragraph: Paragraph) -> int | None:
    try:
        name = paragraph.style.name or ""
    except Exception:
        return None
    match = re.match(r"Heading\s+([1-9])$", name, re.IGNORECASE)
    return int(match.group(1)) if match else None


def top_level_ancestor(elm, body):
    node = elm
    while node is not None and node.getparent() is not body:
        node = node.getparent()
    return node


def _is_empty_para(elm, doc) -> bool:
    if elm.tag != qn("w:p"):
        return False
    paragraph = Paragraph(elm, doc)
    return not paragraph.text.strip() and not elm.findall(".//" + qn("w:drawing"))


def locate_finding_structural(doc):
    """Marker-free detection.  Returns (children, start_index, end_index, note).

    The finding is the heading (level <=3) that directly precedes the
    'Finding ID: VAPT-...' line; the region ends at the next heading (level
    <=3) or the Penetration Testing Summary.  Heading-4 subsections (Evidence,
    Impact, Recommendation, Reference) stay inside the finding."""
    body = doc.element.body
    children = list(body)

    anchor = next(
        (p for p in iter_all_paragraphs(doc)
         if "Finding ID" in p.text and VAPT_TOKEN_RE.search(p.text)),
        None,
    )
    if anchor is None:
        anchor = next((p for p in iter_all_paragraphs(doc) if VAPT_TOKEN_RE.search(p.text)), None)
    if anchor is None:
        return children, None, None, "no Finding ID (VAPT-...) line found"

    anchor_index = children.index(top_level_ancestor(anchor._p, body))

    start_index = None
    for i in range(anchor_index, -1, -1):
        elm = children[i]
        if elm.tag == qn("w:p") and heading_level(Paragraph(elm, doc)) in (1, 2, 3):
            start_index = i
            break
    if start_index is None:
        return children, None, None, "no finding heading found above the Finding ID line"

    end_index = None
    for j in range(anchor_index + 1, len(children)):
        elm = children[j]
        if elm.tag != qn("w:p"):
            continue
        paragraph = Paragraph(elm, doc)
        if heading_level(paragraph) in (1, 2, 3) or "Penetration Testing Summary" in paragraph.text:
            end_index = j
            break
    return children, start_index, end_index, "ok"


def expand_finding_structural(doc, count: int) -> tuple[bool, str]:
    children, start_index, end_index, note = locate_finding_structural(doc)
    if start_index is None:
        return False, note

    body = doc.element.body
    sect_pr = next((c for c in children if c.tag == qn("w:sectPr")), None)
    if end_index is None:
        end_index = children.index(sect_pr) if sect_pr is not None else len(children)

    block = children[start_index:end_index]
    core = list(block)
    while core and _is_empty_para(core[-1], doc):   # drop trailing blank/page-break-only paras
        core.pop()
    if not core:
        core = block

    anchor_pos = start_index + len(core)
    anchor_el = children[anchor_pos] if anchor_pos < len(children) else None

    if count > 1:
        for _ in range(count - 1):
            for elm in core:
                clone = deepcopy(elm)
                strip_bookmarks(clone)   # avoid duplicate TOC bookmark ids
                if anchor_el is not None:
                    anchor_el.addprevious(clone)
                else:
                    body.append(clone)
    return True, f"{count} finding page(s)"


def strip_bookmarks(elm) -> None:
    for tag in ("w:bookmarkStart", "w:bookmarkEnd"):
        for node in elm.findall(".//" + qn(tag)):
            parent = node.getparent()
            if parent is not None:
                parent.remove(node)


def strip_orphan_bookmarks(doc) -> int:
    """Remove unmatched bookmark starts/ends in the body.  Clearing a region (e.g.
    rebuilding 1.2) can delete a bookmark start while its end lives just outside
    the region; the leftover end makes Word treat the .docx as corrupt.  This
    sweep keeps every bookmark start paired with exactly one end."""
    body = doc.element.body
    starts: dict[str, list] = {}
    ends: dict[str, list] = {}
    for el in body.iter(qn("w:bookmarkStart")):
        starts.setdefault(el.get(qn("w:id")), []).append(el)
    for el in body.iter(qn("w:bookmarkEnd")):
        ends.setdefault(el.get(qn("w:id")), []).append(el)

    removed = 0
    for bid, els in list(ends.items()):
        if bid not in starts:
            for el in els:
                el.getparent().remove(el)
                removed += 1
    for bid, els in list(starts.items()):
        if bid not in ends:
            for el in els:
                el.getparent().remove(el)
                removed += 1
    return removed


def set_text_preserving_breaks(paragraph: Paragraph, text: str) -> None:
    """Set a paragraph's visible text into its first text-bearing run (leaving
    page-break / empty runs and bookmarks untouched), blanking other text runs.
    Used for the finding heading (keeps its leading page break) and captions."""
    text_runs = [run for run in paragraph.runs if (run.text or "")]
    if not text_runs:
        paragraph.add_run(text)
        return
    text_runs[0].text = text
    for run in text_runs[1:]:
        run.text = ""


def set_finding_titles(doc, vuln_names: list[str]) -> int:
    """Overwrite each finding's Heading-3 'Vulnerability Name' with the supplied
    name, in document order, so it renders e.g. '7.1.1 IDOR'.  Auto-numbering
    and the page break are preserved."""
    titles = [
        p for p in iter_all_paragraphs(doc)
        if heading_level(p) == 3 and p.text.strip() == TEMPLATE_VULN_TITLE
    ]
    count = 0
    for index, paragraph in enumerate(titles):
        if index < len(vuln_names):
            set_text_preserving_breaks(paragraph, vuln_names[index])
            count += 1
    return count


def find_evidence_and_caption(doc) -> list[tuple[Paragraph, Paragraph | None]]:
    """For every finding (in order) return its 'Evidence' heading paired with the
    Caption placeholder that follows it (the template's 'Figure 1'), or None."""
    paragraphs = list(iter_all_paragraphs(doc))
    pairs: list[tuple[Paragraph, Paragraph | None]] = []
    for index, paragraph in enumerate(paragraphs):
        if heading_level(paragraph) == 4 and paragraph.text.strip().lower().startswith(
            EVIDENCE_LABEL.lower()
        ):
            caption = None
            for follower in paragraphs[index + 1:]:
                if heading_level(follower) is not None:
                    break
                try:
                    style_name = follower.style.name or ""
                except Exception:
                    style_name = ""
                if style_name == "Caption":
                    caption = follower
                    break
            pairs.append((paragraph, caption))
    return pairs


def _new_paragraph_after(cursor: Paragraph, parent) -> Paragraph:
    new_p = OxmlElement("w:p")
    cursor._p.addnext(new_p)
    return Paragraph(new_p, parent)


def insert_poc_named(doc, image_groups: list[list[Path]],
                     descriptions: list[list[str]] | None = None) -> tuple[int, int, int]:
    """Insert each finding's matched images under its Evidence heading, each
    followed by an incrementing 'Figure N' caption (N runs 1..total across the
    whole findings section).  If `descriptions` is given, each finding's
    description paragraphs are inserted directly under the Evidence heading,
    above the screenshots.  Returns (findings, images_inserted, last_figure)."""
    pairs = find_evidence_and_caption(doc)

    caption_template = None
    for _, caption in pairs:
        if caption is not None:
            caption_template = deepcopy(caption._p)
            break

    figure_no = 0
    images_inserted = 0
    for index, (evidence, caption) in enumerate(pairs):
        # description first (sits above the screenshots)
        cursor = evidence
        if descriptions and index < len(descriptions) and descriptions[index]:
            last = insert_evidence_description(doc, evidence, descriptions[index])
            cursor = Paragraph(last, evidence._parent)

        group = image_groups[index] if index < len(image_groups) else []
        width = POC_WIDTH_TABLE_INCHES if paragraph_in_table(evidence) else POC_WIDTH_BODY_INCHES
        caption_source = caption._p if caption is not None else caption_template

        for image_path in group:
            picture_para = _new_paragraph_after(cursor, evidence._parent)
            run = picture_para.add_run()
            try:
                run.add_picture(str(image_path), width=Inches(width))
            except Exception as exc:
                run.add_text(f"[Could not embed image: {image_path.name} ({exc})]")
            cursor = picture_para
            images_inserted += 1

            figure_no += 1
            if caption_source is not None:
                clone = deepcopy(caption_source)
                strip_bookmarks(clone)
                cursor._p.addnext(clone)
                caption_para = Paragraph(clone, evidence._parent)
                set_text_preserving_breaks(caption_para, f"{FIGURE_LABEL} {figure_no}")
                cursor = caption_para

        # remove the template's placeholder caption (replaced by numbered ones)
        if caption is not None:
            parent = caption._p.getparent()
            if parent is not None:
                parent.remove(caption._p)

    return len(pairs), images_inserted, figure_no


# =============================================================================
# PoC image discovery + insertion
# =============================================================================

def find_poc_folder(base_dir: Path) -> Path | None:
    subdirs = [d for d in base_dir.iterdir() if d.is_dir() and not d.name.startswith(".")]

    def has_any_image(folder: Path) -> bool:
        return any(is_image(p) for p in folder.rglob("*"))

    hinted = [d for d in subdirs if any(h in d.name.lower() for h in POC_FOLDER_HINTS)]
    for folder in sorted(hinted, key=lambda p: natural_key(p.name)):
        if has_any_image(folder):
            return folder
    with_images = [d for d in subdirs if has_any_image(d)]
    if len(with_images) == 1:
        return with_images[0]
    return None


def normalize_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def match_images_by_name(poc_dir: Path | None, vuln_names: list[str]):
    """Match images to vulnerabilities by name.  An image belongs to a vuln if
    the vuln's normalized name appears in the image's path (filename or any
    parent folder under the PoC dir).  When several names match, the longest
    wins (so 'SQL Injection' beats 'SQL').  Returns (groups, unmatched) where
    groups is aligned to vuln_names order."""
    groups: list[list[Path]] = [[] for _ in vuln_names]
    unmatched: list[Path] = []
    if poc_dir is None:
        return groups, unmatched

    norm_names = [normalize_name(name) for name in vuln_names]
    images = [p for p in poc_dir.rglob("*") if is_image(p)]

    for image in images:
        try:
            relative = image.relative_to(poc_dir)
        except ValueError:
            relative = Path(image.name)
        haystack = normalize_name(str(relative.with_suffix("")))
        best_index, best_len = None, 0
        for index, norm in enumerate(norm_names):
            if norm and norm in haystack and len(norm) > best_len:
                best_index, best_len = index, len(norm)
        if best_index is None:
            unmatched.append(image)
        else:
            groups[best_index].append(image)

    for group in groups:
        group.sort(key=lambda p: natural_key(p.name))
    return groups, unmatched


# =============================================================================
# Finding ID re-sequencing
# =============================================================================

def resequence_finding_ids(doc) -> int:
    """Renumber every Finding ID token (VAPT-...) in document order to
    VAPT-001, VAPT-002, ...  Summary tables that only carry the words
    'Finding ID' without a VAPT token are left alone."""
    counter = 0
    for paragraph in iter_all_paragraphs(doc):
        if not VAPT_TOKEN_RE.search(paragraph.text):
            continue
        counter += 1
        new_id = f"VAPT-{counter:03d}"
        replaced = False
        for run in paragraph.runs:
            if "VAPT-" in run.text:
                run.text = VAPT_TOKEN_RE.sub(new_id, run.text)
                replaced = True
        if not replaced and paragraph.runs:
            paragraph.runs[0].text = VAPT_TOKEN_RE.sub(new_id, paragraph.text)
            for run in paragraph.runs[1:]:
                run.text = ""
    return counter


# =============================================================================
# OWASP Top 10 category + reference link
# =============================================================================

def classify_owasp(vuln_name: str):
    """Return (code, title, url) for a vulnerability name, or None if no rule
    matches."""
    haystack = normalize_name(vuln_name)
    for keywords, code in OWASP_RULES:
        if any(keyword in haystack for keyword in keywords):
            title, url = OWASP_TOP10_2025[code]
            return code, title, url
    return None


def add_hyperlink(paragraph: Paragraph, url: str, text: str) -> None:
    """Append a clickable external hyperlink to a paragraph (falls back to a
    plain text run if the relationship cannot be created)."""
    try:
        r_id = paragraph.part.relate_to(url, RT.HYPERLINK, is_external=True)
    except Exception:
        paragraph.add_run(f"{text} ({url})")
        return
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)
    run = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "0563C1")
    rpr.append(color)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    rpr.append(underline)
    run.append(rpr)
    text_el = OxmlElement("w:t")
    text_el.set(XML_SPACE, "preserve")
    text_el.text = text
    run.append(text_el)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


def get_finding_segments(doc) -> list[list]:
    """Return, in document order, each finding as the list of <w:body> children
    spanning its heading (level <=3) through the element before the next
    heading (level <=3) or the Summary.  Only segments that contain a
    'Finding ID ... VAPT' line are returned."""
    body = doc.element.body
    children = list(body)
    starts = [
        i for i, c in enumerate(children)
        if c.tag == qn("w:p") and heading_level(Paragraph(c, doc)) == 3
    ]
    segments = []
    for start in starts:
        end = len(children)
        for j in range(start + 1, len(children)):
            c = children[j]
            if c.tag == qn("w:sectPr"):
                end = j
                break
            if c.tag == qn("w:p"):
                p = Paragraph(c, doc)
                if heading_level(p) in (1, 2, 3) or "Penetration Testing Summary" in p.text:
                    end = j
                    break
        segment = children[start:end]
        text = " ".join(element_text(e) for e in segment)
        if "Finding ID" in text and "VAPT" in text:
            segments.append(segment)
    return segments


def populate_owasp(doc, vuln_names: list[str]) -> list[tuple[str, str | None]]:
    """For each finding (in order) set the OWASP Top 10 cell and add the
    matching OWASP reference link under the Reference heading.  Returns a list
    of (vuln_name, code-or-None) for reporting."""
    segments = get_finding_segments(doc)
    results: list[tuple[str, str | None]] = []

    for index, segment in enumerate(segments):
        name = vuln_names[index] if index < len(vuln_names) else ""
        match = classify_owasp(name)
        results.append((name, match[0] if match else None))
        if match is None:
            continue
        code, title, url = match

        # 1) OWASP Top 10 cell in the finding table
        table_el = next((e for e in segment if e.tag == qn("w:tbl")), None)
        if table_el is not None:
            table = Table(table_el, doc)
            target = None
            for row in table.rows:
                for cell in row.cells:
                    if "OWASP" in cell.text:
                        target = cell
                        break
                if target is not None:
                    break
            if target is not None:
                cell_para = target.paragraphs[0]
                set_text_preserving_breaks(
                    cell_para, f"OWASP Top 10: {code}:2025 - {title}"
                )
                for run in cell_para.runs:
                    run.bold = False          # OWASP value in normal weight
                for extra in target.paragraphs[1:]:
                    extra._p.getparent().remove(extra._p)

        # 2) Reference link under the Reference heading
        reference = None
        for e in segment:
            if e.tag == qn("w:p"):
                p = Paragraph(e, doc)
                if heading_level(p) == 4 and p.text.strip().lower().startswith("reference"):
                    reference = p
                    break
        if reference is not None:
            link_para = _new_paragraph_after(reference, reference._parent)
            add_hyperlink(link_para, url, f"OWASP Top 10 2025 - {code}:2025 {title}")

    return results


# =============================================================================
# Knowledge base: learn Impact / Recommendation / Evidence text, reuse later
# =============================================================================

KB_README = [
    "Saint Fox VAPT knowledge base - safe to edit by hand.",
    "Each top-level key is a vulnerability name (e.g. 'SQL Injection').",
    "Under it, 'impact', 'recommendation' and 'evidence' are lists of paragraphs",
    "  (each string in the list becomes one paragraph in the report).",
    "To add a vulnerability manually: copy a block below, rename the key, edit text.",
    "Matching is case-insensitive: 'SQL Injection' and 'sql injection' are the same.",
    "The script also fills this file automatically from finished reports; your",
    "  manual edits are kept and merged (newest non-empty content wins per field).",
    "Keys starting with '_' (like this one) are notes and are ignored by the script.",
]

_KB_FIELDS = ("impact", "recommendation", "evidence")


def _normalize_entry(raw: object) -> dict:
    """Coerce one KB entry into {impact:[...], recommendation:[...], evidence:[...]}
    accepting strings or lists, plus legacy '*_text' / '*_xml' fields."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, list[str]] = {}
    legacy = {"impact": "impact_text",
              "recommendation": "recommendation_text",
              "evidence": "description_text"}
    for field in _KB_FIELDS:
        val = raw.get(field)
        if val is None and field == "evidence":
            val = raw.get("description")            # friendly alias
        if isinstance(val, str):
            lines = [ln for ln in val.split("\n") if ln.strip()]
        elif isinstance(val, list):
            lines = [str(x).strip() for x in val if str(x).strip()]
        else:
            lines = None
        if not lines:                               # fall back to legacy plain text
            text = raw.get(legacy[field])
            if text:
                lines = [ln for ln in str(text).split("\n") if ln.strip()]
        if lines:
            out[field] = lines
    return out


def load_kb(path: Path) -> dict:
    """Load the KB, migrating any older XML-based format to clean plain text and
    dropping note keys (anything starting with '_')."""
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    kb: dict[str, dict] = {}
    for key, val in raw.items():
        if key.startswith("_"):
            continue
        entry = _normalize_entry(val)
        if entry:
            kb[key] = entry
    return kb


def save_kb(path: Path, kb: dict) -> None:
    """Write the KB as readable JSON: a README note first, then vulnerabilities
    sorted alphabetically."""
    ordered: dict[str, object] = {"_README": KB_README}
    for key in sorted((k for k in kb if not k.startswith("_")), key=str.lower):
        ordered[key] = kb[key]
    path.write_text(json.dumps(ordered, indent=2, ensure_ascii=False), encoding="utf-8")


def kb_lookup(kb: dict, name: str) -> dict | None:
    """Find an entry by case-insensitive vulnerability-name match."""
    target = normalize_name(name)
    for key, val in kb.items():
        if key.startswith("_"):
            continue
        if normalize_name(key) == target:
            return val
    return None


def para_xml(paragraph: Paragraph) -> str:
    return etree.tostring(paragraph._p).decode("utf-8")


def paragraphs_text(paragraphs: list[Paragraph]) -> str:
    return "\n".join(p.text for p in paragraphs).strip()


def has_real_text(paragraphs: list[Paragraph]) -> bool:
    return any(p.text.strip() for p in paragraphs)


def finding_sections(segment, doc) -> dict:
    """Locate the body-level heading paragraphs inside one finding segment."""
    sections = {"h3": None, "evidence": None, "impact": None,
                "recommendation": None, "reference": None}
    for elm in segment:
        if elm.tag != qn("w:p"):
            continue
        p = Paragraph(elm, doc)
        lvl = heading_level(p)
        text = p.text.strip().lower()
        if lvl == 3 and sections["h3"] is None:
            sections["h3"] = p
        elif lvl == 4:
            if text.startswith(EVIDENCE_LABEL.lower()) and sections["evidence"] is None:
                sections["evidence"] = p
            elif text.startswith(IMPACT_LABEL.lower()) and sections["impact"] is None:
                sections["impact"] = p
            elif text.startswith(RECOMMENDATION_LABEL.lower()) and sections["recommendation"] is None:
                sections["recommendation"] = p
            elif text.startswith(REFERENCE_LABEL.lower()) and sections["reference"] is None:
                sections["reference"] = p
    return sections


def body_paras_between(doc, start_para: Paragraph, end_para: Paragraph) -> list[Paragraph]:
    """Body-level paragraphs strictly between two heading paragraphs."""
    body = doc.element.body
    children = list(body)
    try:
        i = children.index(start_para._p)
        j = children.index(end_para._p)
    except ValueError:
        return []
    out = []
    for elm in children[i + 1:j]:
        if elm.tag == qn("w:p"):
            out.append(Paragraph(elm, doc))
    return out


def evidence_text_paras(doc, sections) -> list[Paragraph]:
    """Evidence paragraphs that are real text (exclude screenshots + captions)."""
    if not sections["evidence"] or not sections["impact"]:
        return []
    paras = body_paras_between(doc, sections["evidence"], sections["impact"])
    result = []
    for p in paras:
        if p._p.findall(".//" + qn("w:drawing")):
            continue
        try:
            if (p.style.name or "") == "Caption":
                continue
        except Exception:
            pass
        if p.text.strip():
            result.append(p)
    return result


def harvest_report(path: Path) -> dict:
    """Extract {display_name: {impact, recommendation, evidence}} as plain-text
    paragraph lists from a filled report."""
    learned = {}
    try:
        doc = Document(str(path))
    except Exception:
        return learned

    def texts(paras: list[Paragraph]) -> list[str]:
        return [p.text.strip() for p in paras if p.text.strip()]

    for segment in get_finding_segments(doc):
        sections = finding_sections(segment, doc)
        if not sections["h3"]:
            continue
        name = sections["h3"].text.strip()
        if not name or name == TEMPLATE_VULN_TITLE:
            continue

        entry: dict[str, list[str]] = {}
        if sections["impact"] and sections["recommendation"]:
            imp = texts(body_paras_between(doc, sections["impact"], sections["recommendation"]))
            if imp:
                entry["impact"] = imp
        if sections["recommendation"] and sections["reference"]:
            rec = texts(body_paras_between(doc, sections["recommendation"], sections["reference"]))
            if rec:
                entry["recommendation"] = rec
        evid = texts(evidence_text_paras(doc, sections))
        if evid:
            entry["evidence"] = evid

        if entry:
            learned[name] = entry
    return learned


def learn_into_kb(kb: dict, learned: dict) -> list[str]:
    """Merge harvested entries into the KB (latest non-empty wins per field),
    matching existing vulnerabilities case-insensitively so casing/manual keys are
    preserved.  Returns the vuln names added or updated."""
    changed = []
    for display, entry in learned.items():
        existing_key = None
        for k in kb:
            if not k.startswith("_") and normalize_name(k) == normalize_name(display):
                existing_key = k
                break
        key = existing_key or display
        current = kb.get(key, {})
        before = json.dumps(current, sort_keys=True)
        merged = dict(current)
        for field in _KB_FIELDS:
            if entry.get(field):
                merged[field] = entry[field]
        if json.dumps(merged, sort_keys=True) != before:
            kb[key] = merged
            changed.append(key)
    return changed


def auto_learn(base_dir: Path, kb: dict) -> list[str]:
    """Learn from any previously generated (and presumably filled) reports."""
    changed = []
    for report in sorted(base_dir.glob("SFC-VAPT-v-*.docx")):
        if report.name.startswith("~$"):
            continue
        changed += learn_into_kb(kb, harvest_report(report))
    return changed


# =============================================================================
# Applying KB content into a fresh finding (alignment-preserving)
# =============================================================================

def _clone_para_from_xml(xml: str):
    elm = etree.fromstring(xml.encode("utf-8"))
    strip_bookmarks(elm)
    return elm


def fill_block(doc, start_para: Paragraph, end_para: Paragraph, xml_list: list[str]) -> None:
    """Replace the body paragraphs between two headings with the stored ones."""
    for p in body_paras_between(doc, start_para, end_para):
        p._p.getparent().remove(p._p)
    for xml in xml_list:
        end_para._p.addprevious(_clone_para_from_xml(xml))


def _normal_para(doc, proto, text: str):
    """Build a body paragraph carrying `text`: clone a style prototype if given
    (to match the section's placeholder style), else a plain Normal paragraph."""
    if proto is not None:
        elm = deepcopy(proto)
        strip_bookmarks(elm)
        set_text_preserving_breaks(Paragraph(elm, None), text)
        return elm
    p = doc.add_paragraph(text, style="Normal")
    doc.element.body.remove(p._p)
    return p._p


def fill_section_text(doc, start_para: Paragraph, end_para: Paragraph, lines: list[str]) -> None:
    """Replace the body paragraphs between two headings with one paragraph per
    line of stored text (keeping the placeholder's style)."""
    existing = body_paras_between(doc, start_para, end_para)
    proto = deepcopy(existing[0]._p) if existing else None
    for p in existing:
        p._p.getparent().remove(p._p)
    for line in (lines or []):
        end_para._p.addprevious(_normal_para(doc, proto, line))


def insert_evidence_description(doc, evidence_para: Paragraph, lines: list[str]):
    """Insert description paragraphs right after the Evidence heading (i.e. above
    the screenshots).  Returns the last inserted element (or the heading's element
    if nothing was inserted)."""
    cursor = evidence_para._p
    for line in (lines or []):
        elm = _normal_para(doc, None, line)
        cursor.addnext(elm)
        cursor = elm
    return cursor


def _entry_paragraph(doc, proto, style_name: str, text: str):
    """Build a Key-Findings paragraph: clone the template's placeholder (to keep
    its exact style) if available, else create one with the named style."""
    if proto is not None:
        elm = deepcopy(proto)
        strip_bookmarks(elm)
        set_text_preserving_breaks(Paragraph(elm, None), text)
        return elm
    para = doc.add_paragraph(text, style=style_name)   # appended at end...
    doc.element.body.remove(para._p)                   # ...detach for repositioning
    return para._p


def populate_key_findings_summary(doc, entries: list[tuple[str, str]]) -> int:
    """Fill '1.2 Key Findings Summary'.  Each finding becomes a Heading-4 line
    with the vulnerability name followed by Normal paragraph(s) holding its
    evidence text - matching the template's own placeholder (an empty Heading 4
    + Normal) so styling/alignment is preserved."""
    body = doc.element.body
    children = list(body)

    heading_idx = None
    for i, elm in enumerate(children):
        if elm.tag == qn("w:p"):
            p = Paragraph(elm, doc)
            if heading_level(p) == 2 and p.text.strip() == KEY_FINDINGS_HEADING:
                heading_idx = i
                break
    if heading_idx is None:
        return 0

    end_idx = len(children)
    for j in range(heading_idx + 1, len(children)):
        elm = children[j]
        if elm.tag == qn("w:sectPr"):
            end_idx = j
            break
        if elm.tag == qn("w:p") and heading_level(Paragraph(elm, doc)) in (1, 2):
            end_idx = j
            break
    region = children[heading_idx + 1:end_idx]
    anchor = children[end_idx] if end_idx < len(children) else None

    # Prototypes from the template's placeholder / prior entries: first Heading 4
    # + the Normal paragraph that follows it.
    name_proto = desc_proto = None
    first_h4_pos = None
    for k, elm in enumerate(region):
        if elm.tag == qn("w:p") and heading_level(Paragraph(elm, doc)) == 4:
            name_proto = deepcopy(elm)
            first_h4_pos = k
            if k + 1 < len(region) and region[k + 1].tag == qn("w:p"):
                desc_proto = deepcopy(region[k + 1])
            break

    # Clear the managed area (everything from the first entry onward, plus any
    # stray empty paragraphs) but keep genuine intro text before the entries.
    for k, elm in enumerate(region):
        if elm.tag != qn("w:p"):
            continue
        p = Paragraph(elm, doc)
        empty = not p.text.strip() and not elm.findall(".//" + qn("w:drawing"))
        if (first_h4_pos is not None and k >= first_h4_pos) or empty:
            body.remove(elm)

    def place(elm):
        if anchor is not None:
            anchor.addprevious(elm)
        else:
            body.append(elm)

    written = 0
    for name, text in entries:
        place(_entry_paragraph(doc, name_proto, "Heading 4", name))
        lines = [ln for ln in (text or "").split("\n") if ln.strip()] or [""]
        for line in lines:
            place(_entry_paragraph(doc, desc_proto, "Normal", line))
        written += 1
    return written


# =============================================================================
# Discovery + tiny prompts
# =============================================================================

def find_template_docx(base_dir: Path) -> Path:
    candidates = []
    for path in base_dir.glob("*.docx"):
        name = path.name
        if name.startswith("~$") or name.startswith("SFC-VAPT-v-"):
            continue
        if name.lower().endswith("_expanded.docx"):
            continue
        candidates.append(path)
    if not candidates:
        raise FileNotFoundError(
            f"No template .docx found in {base_dir}. "
            "Place exactly one VAPT template next to this script."
        )
    if len(candidates) > 1:
        listing = "\n  ".join(sorted(p.name for p in candidates))
        raise RuntimeError("More than one candidate .docx found - leave only the "
                           f"template beside the script:\n  {listing}")
    return candidates[0]


def ask_client_name() -> str:
    while True:
        value = input("New client name: ").strip()
        if value:
            return value
        print("  Client name cannot be empty.")


def ask_vuln_count(default: int | None) -> int:
    prompt = "Number of findings"
    if default:
        prompt += f" [{default}]"
    prompt += ": "
    while True:
        raw = input(prompt).strip()
        if not raw and default:
            return default
        if raw.isdigit() and int(raw) >= 1:
            return int(raw)
        print("  Enter a whole number of 1 or more.")


def ask_vuln_names(count: int) -> list[str]:
    print(f"Enter the {count} vulnerability name(s) (used as 7.1.x headings and "
          "to match PoC images):")
    names: list[str] = []
    for index in range(1, count + 1):
        while True:
            value = input(f"  Vulnerability #{index} name: ").strip()
            if value:
                names.append(value)
                break
            print("    Name cannot be empty.")
    return names


def ask_yes_no(question: str, default_yes: bool = True) -> bool:
    suffix = " [Y/n]: " if default_yes else " [y/N]: "
    while True:
        raw = input(question + suffix).strip().lower()
        if not raw:
            return default_yes
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("    Please answer y or n.")


# =============================================================================
# Pipeline
# =============================================================================

def apply_kb_impact_recommendation(doc, vuln_names, kb, decisions) -> tuple[int, int]:
    """Fill Impact / Recommendation from the KB for findings whose vuln the user
    chose to auto-populate.  Returns (impact_filled, recommendation_filled)."""
    impact_n = rec_n = 0
    segments = get_finding_segments(doc)
    for index, segment in enumerate(segments):
        if index >= len(vuln_names):
            break
        name = vuln_names[index]
        if not decisions.get(name):
            continue
        entry = kb_lookup(kb, name)
        if not entry:
            continue
        sections = finding_sections(segment, doc)
        if entry.get("impact") and sections["impact"] and sections["recommendation"]:
            fill_section_text(doc, sections["impact"], sections["recommendation"], entry["impact"])
            impact_n += 1
        if entry.get("recommendation") and sections["recommendation"] and sections["reference"]:
            fill_section_text(doc, sections["recommendation"], sections["reference"],
                              entry["recommendation"])
            rec_n += 1
    return impact_n, rec_n


def collect_key_findings_entries(doc) -> list[tuple[str, str]]:
    """Read each finding's name + current evidence text for the summary."""
    entries = []
    for segment in get_finding_segments(doc):
        sections = finding_sections(segment, doc)
        if not sections["h3"]:
            continue
        name = sections["h3"].text.strip()
        text = paragraphs_text(evidence_text_paras(doc, sections))
        entries.append((name, text))
    return entries


# =============================================================================
# Open report + live "sync on save" loop
# =============================================================================

def open_report(path: Path) -> None:
    """Open the finished report in the OS default application (non-blocking)."""
    try:
        if platform.system() == "Windows":
            os.startfile(str(path))                       # type: ignore[attr-defined]
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        print(f"  (could not auto-open; open it manually: {path})")


def evidence_signature(path: Path):
    """A hashable snapshot of every finding's name + evidence text, used to tell
    real edits apart from the script's own writes."""
    return tuple(collect_key_findings_entries(Document(str(path))))


def sync_key_findings_file(path: Path) -> int:
    """Re-read the report, rebuild 1.2 Key Findings Summary, the High Level
    Summary and the Key Recommendations tables from the findings, and save in
    place.  Raises on write failure (e.g. file locked)."""
    doc = Document(str(path))
    entries = collect_key_findings_entries(doc)
    written = populate_key_findings_summary(doc, entries)
    names = [name for name, _ in entries]
    populate_high_level_summary(doc, names)
    populate_recommendation_tables(doc, names, collect_finding_recommendations(doc))
    strip_orphan_bookmarks(doc)
    doc.save(str(path))
    return written


def _safe_mtime(path: Path):
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def _watch_file_loop(path: Path, poll_seconds: float = 2.0) -> None:
    """Fallback when no live Word link is available: poll the evidence content and
    write 1.2 back to the file whenever it is writable (applies once Word closes/
    releases the lock).  Not live while the document is open."""
    print(f"\nWatching '{path.name}' - edit the Evidence sections and save; "
          "section 1.2 will re-sync when the file is writable. Press Ctrl+C to stop.")
    try:
        applied = evidence_signature(path)
    except Exception:
        applied = None
    locked_notified = False
    while True:
        time.sleep(poll_seconds)
        try:
            sig = evidence_signature(path)
        except Exception:
            continue
        if sig == applied:
            continue
        try:
            count = sync_key_findings_file(path)
        except (PermissionError, OSError):
            if not locked_notified:
                print("  Word has the file open/locked - 1.2 will sync the moment "
                      "you close the document (or it becomes writable).")
                locked_notified = True
            continue
        applied = sig
        locked_notified = False
        print(f"  [{time.strftime('%H:%M:%S')}] re-synced 1.2 ({count} entr(y/ies)) "
              "- reload the file in Word to see it.")


# --- Live Word (COM) sync: reload-on-save --------------------------------------

def _open_word_live(path: Path):
    """Open the report through Word via COM (Windows + pywin32) so we hold the
    live Application/Document objects directly - no attach/match guesswork and it
    bypasses Protected View.  Returns (app, doc) or (None, None) if unavailable."""
    try:
        import pythoncom              # noqa: F401  (part of pywin32)
        import win32com.client
    except Exception:
        return None, None
    try:
        pythoncom.CoInitialize()
    except Exception:
        pass
    try:
        app = win32com.client.Dispatch("Word.Application")
        app.Visible = True
        doc = app.Documents.Open(os.path.abspath(str(path)))
        try:
            app.Activate()
        except Exception:
            pass
        return app, doc
    except Exception as exc:
        print(f"  (could not open via Word COM: {exc})")
        return None, None


def _find_open_document(app, abspath: str):
    try:
        docs = app.Documents
        for i in range(1, docs.Count + 1):
            d = docs.Item(i)
            try:
                if os.path.normcase(os.path.abspath(d.FullName)) == os.path.normcase(abspath):
                    return d
            except Exception:
                continue
    except Exception:
        pass
    return None


def _watch_live_com(app, doc, path: Path, poll_seconds: float) -> None:
    """Live sync that actually works: watch the open document for a manual save;
    when you save, close it, run the proven python-docx sync (1.2 Key Findings
    Summary + High Level + Key Recommendations tables), and reopen it so the
    changes are visible.  Reuses the exact code paths used at generation."""
    abspath = os.path.abspath(str(path))
    print("\n" + "=" * 72)
    print("  LIVE SYNC CONNECTED to:  " + os.path.basename(abspath))
    print("  Type your Evidence / Recommendation text under any finding, then")
    print("  press Ctrl+S (Save).  On each save, section 1.2 and the 1.4 / 9 Key")
    print("  Recommendations tables refresh automatically (the document reloads")
    print("  for a moment).  Press Ctrl+C here to stop.")
    print("=" * 72)

    try:
        last_saved = bool(doc.Saved)
    except Exception:
        last_saved = True

    while True:
        time.sleep(poll_seconds)
        try:
            saved = bool(doc.Saved)
        except Exception:
            doc = _find_open_document(app, abspath)
            if doc is None:
                print("Document closed - live sync stopped.")
                return
            continue

        if saved and not last_saved:
            print(f"  [{time.strftime('%H:%M:%S')}] save detected - syncing...")
            scroll = None
            try:
                scroll = app.ActiveWindow.VerticalPercentScrolled
            except Exception:
                pass
            try:
                doc.Close(SaveChanges=0)            # 0 = wdDoNotSaveChanges (you already saved)
            except Exception as exc:
                print(f"  (could not close to sync: {exc})")
                last_saved = True
                continue
            try:
                n = sync_key_findings_file(Path(abspath))
            except Exception as exc:
                print(f"  (sync error: {exc})")
                n = 0
            try:
                doc = app.Documents.Open(abspath)
                try:
                    app.Activate()
                    if scroll is not None:
                        app.ActiveWindow.VerticalPercentScrolled = scroll
                except Exception:
                    pass
            except Exception as exc:
                print(f"  (could not reopen: {exc})")
                return
            last_saved = True
            print(f"  [{time.strftime('%H:%M:%S')}] synced 1.2 ({n} entr(y/ies)) + "
                  "Key Recommendations tables; document reloaded.")
        else:
            last_saved = saved


def watch_and_sync(path: Path, poll_seconds: float = 2.0) -> None:
    """Open the report and keep 1.2 Key Findings Summary in sync.  Preferred path:
    open through Word via COM (Windows + pywin32) and update 1.2 *inside the live
    document* as you type.  Fallback: OS-open + file-based sync."""
    app, doc = _open_word_live(path)
    if doc is not None:
        _watch_live_com(app, doc, path, poll_seconds)
        return
    print("\n" + "=" * 72)
    print("  LIVE WORD UPDATES ARE OFF (pywin32 / Word COM not available).")
    print("  For 1.2 to update automatically while the document stays open, run:")
    print("      pip install pywin32")
    print("  then start the script again.  Falling back to file-sync for now")
    print("  (1.2 is written when the file is writable, i.e. after you close it).")
    print("=" * 72)
    open_report(path)
    _watch_file_loop(path, poll_seconds)


# =============================================================================
# Section 6 - High Level Summary table
# =============================================================================

def _max_bookmark_id(doc) -> int:
    mx = 0
    for bs in doc.element.body.iter(qn("w:bookmarkStart")):
        try:
            mx = max(mx, int(bs.get(qn("w:id"))))
        except (TypeError, ValueError):
            pass
    return mx


def _ensure_heading_bookmark(paragraph: Paragraph, name: str, bm_id: int) -> None:
    """Wrap a heading paragraph in a bookmark (idempotent by name) so internal
    hyperlinks can jump to it."""
    p = paragraph._p
    for bs in p.iter(qn("w:bookmarkStart")):
        if bs.get(qn("w:name")) == name:
            return
    start = OxmlElement("w:bookmarkStart")
    start.set(qn("w:id"), str(bm_id))
    start.set(qn("w:name"), name)
    end = OxmlElement("w:bookmarkEnd")
    end.set(qn("w:id"), str(bm_id))
    pPr = p.find(qn("w:pPr"))
    if pPr is not None:
        pPr.addnext(start)
    else:
        p.insert(0, start)
    p.append(end)


def _tc_first_para(tc):
    """Return the cell's first paragraph, dropping extra paragraphs and clearing
    any existing runs / hyperlinks."""
    paras = tc.findall(qn("w:p"))
    if not paras:
        p = OxmlElement("w:p")
        tc.append(p)
        return p
    first = paras[0]
    for extra in paras[1:]:
        tc.remove(extra)
    for child in list(first):
        if child.tag in (qn("w:r"), qn("w:hyperlink")):
            first.remove(child)
    return first


def _tc_set_text(tc, text: str) -> None:
    first = _tc_first_para(tc)
    if text:
        run = OxmlElement("w:r")
        t = OxmlElement("w:t")
        t.set(XML_SPACE, "preserve")
        t.text = text
        run.append(t)
        first.append(run)


def _tc_set_internal_link(tc, anchor: str, text: str) -> None:
    first = _tc_first_para(tc)
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("w:anchor"), anchor)
    run = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    rstyle = OxmlElement("w:rStyle")
    rstyle.set(qn("w:val"), "Hyperlink")
    rpr.append(rstyle)
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "0563C1")
    rpr.append(color)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    rpr.append(underline)
    run.append(rpr)
    t = OxmlElement("w:t")
    t.set(XML_SPACE, "preserve")
    t.text = text
    run.append(t)
    hyperlink.append(run)
    first.append(hyperlink)


def _tc_set_lines(tc, lines: list[str]) -> None:
    """Fill a cell with one paragraph per line of text (keeps the cell's style)."""
    first = _tc_first_para(tc)
    lines = [ln for ln in (lines or []) if ln]
    if not lines:
        return

    def _put(p, text):
        run = OxmlElement("w:r")
        t = OxmlElement("w:t")
        t.set(XML_SPACE, "preserve")
        t.text = text
        run.append(t)
        p.append(run)

    _put(first, lines[0])
    prev = first
    for extra in lines[1:]:
        newp = deepcopy(first)
        for child in list(newp):
            if child.tag in (qn("w:r"), qn("w:hyperlink")):
                newp.remove(child)
        _put(newp, extra)
        prev.addnext(newp)
        prev = newp


def _fill_findings_table(doc, table, vuln_names: list[str],
                         rec_texts: list[list[str]] | None = None) -> int:
    """Fill a Sec./Finding ID/Issue/Severity[/Recommendation] table: one row per
    finding under 'Black Box Approach'.  Finding ID is hyperlinked to the finding
    heading; Severity is left blank; Recommendation (5-col tables) is filled from
    each finding's Recommendation section."""
    tbl = table._tbl
    rows = table.rows
    ncols = len(table.columns)

    bb_index = None
    for ri, row in enumerate(rows):
        tcs = row._tr.findall(qn("w:tc"))
        if len(tcs) == 1:
            text = "".join(x.text or "" for x in tcs[0].iter(qn("w:t"))).strip()
            if "black box" in text.lower():
                bb_index = ri
                break
    if bb_index is None:
        bb_index = 0

    proto = None
    for row in rows[1:]:
        if len(row._tr.findall(qn("w:tc"))) == ncols:
            proto = deepcopy(row._tr)
            break
    if proto is None:
        proto = deepcopy(rows[0]._tr)

    anchor_tr = rows[bb_index]._tr
    for row in rows[bb_index + 1:]:
        if len(row._tr.findall(qn("w:tc"))) == 1:
            break
        tbl.remove(row._tr)

    segments = get_finding_segments(doc)
    bm_base = _max_bookmark_id(doc) + 1
    cursor = anchor_tr
    written = 0
    for index, name in enumerate(vuln_names):
        anchor_name = f"_VAPT_{index + 1:03d}"
        if index < len(segments):
            h3 = finding_sections(segments[index], doc)["h3"]
            if h3 is not None:
                _ensure_heading_bookmark(h3, anchor_name, bm_base + index)

        new_tr = deepcopy(proto)
        cells = new_tr.findall(qn("w:tc"))
        if len(cells) >= 4:
            _tc_set_text(cells[0], f"7.1.{index + 1}")
            _tc_set_internal_link(cells[1], anchor_name, f"VAPT-{index + 1:03d}")
            _tc_set_text(cells[2], name)
            _tc_set_text(cells[3], "")                       # Severity blank
        if len(cells) >= 5:
            rec = rec_texts[index] if rec_texts and index < len(rec_texts) else []
            _tc_set_lines(cells[4], rec)                     # Recommendation
        cursor.addnext(new_tr)
        cursor = new_tr
        written += 1
    return written


def find_high_level_table(doc):
    """Section 6 table: exactly 4 columns Sec. | Finding ID | Issue | Severity."""
    want = ["sec.", "finding id", "issue", "severity"]
    for table in doc.tables:
        if len(table.columns) == 4:
            header = [c.text.strip().lower() for c in table.rows[0].cells[:4]]
            if header == want:
                return table
    return None


def find_recommendation_tables(doc) -> list:
    """The 1.4 and Section 9 'Key Recommendations' tables: 5 columns ending in
    Recommendation."""
    want = ["sec.", "finding id", "issue", "severity", "recommendation"]
    out = []
    for table in doc.tables:
        if len(table.columns) == 5:
            header = [c.text.strip().lower() for c in table.rows[0].cells[:5]]
            if header == want:
                out.append(table)
    return out


def collect_finding_recommendations(doc) -> list[list[str]]:
    """Per finding (in order), the current Recommendation-section paragraphs."""
    out = []
    for segment in get_finding_segments(doc):
        sections = finding_sections(segment, doc)
        if not sections["h3"]:
            continue
        lines: list[str] = []
        if sections["recommendation"] and sections["reference"]:
            lines = [p.text.strip()
                     for p in body_paras_between(doc, sections["recommendation"],
                                                 sections["reference"])
                     if p.text.strip()]
        out.append(lines)
    return out


def populate_high_level_summary(doc, vuln_names: list[str]) -> int:
    table = find_high_level_table(doc)
    return _fill_findings_table(doc, table, vuln_names) if table is not None else 0


def populate_recommendation_tables(doc, vuln_names: list[str],
                                   rec_texts: list[list[str]]) -> int:
    total = 0
    for table in find_recommendation_tables(doc):
        total += _fill_findings_table(doc, table, vuln_names, rec_texts)
    return total


# ----------------------------------------------------------------------------
# Section 4 - Vulnerability Analysis (imported from a Nessus-style template.csv)
# ----------------------------------------------------------------------------
VA_CSV_FILENAME = "template.csv"
VA_SECTION_TITLE = "Vulnerability Analysis"          # Section-4 H1
VA_VULN_TITLE = "Vulnerability Name"                 # the 4.1 H2 placeholder
VA_ALLOWED = ("critical", "high", "medium", "low")   # severities kept (drop Info/None)
VA_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# CSV column aliases (case-insensitive); first match wins.  Defaults match a
# standard Nessus .csv export.
VA_COLUMN_ALIASES = {
    "name":     ("name", "vulnerability", "plugin name", "title"),
    "risk":     ("risk", "severity", "risk factor"),
    "host":     ("host", "ip", "ip address", "asset", "host name", "hostname"),
    "port":     ("port",),
    "protocol": ("protocol",),
    "synopsis": ("synopsis", "description"),
    "solution": ("solution", "recommendation", "remediation", "fix"),
}


def _as_lines(text: str) -> list[str]:
    """Split a CSV cell into paragraph lines (Nessus puts newlines in long text)."""
    if not text:
        return [""]
    parts = [seg.strip() for seg in re.split(r"\r\n|\r|\n", text)]
    parts = [seg for seg in parts if seg]
    return parts or [""]


def _csv_column_map(fieldnames) -> dict:
    """Map our logical fields to the CSV's real column names (case-insensitive)."""
    lower = {(name or "").strip().lower(): name for name in (fieldnames or [])}
    chosen = {}
    for key, aliases in VA_COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lower:
                chosen[key] = lower[alias]
                break
    return chosen


def read_va_findings(csv_path: Path):
    """Read a Nessus-style CSV, keep only Critical/High/Medium/Low rows and group
    them by vulnerability name.  Nessus exports one row per host/port/plugin, so
    impacted hosts are aggregated per vulnerability.  Returns (items, meta) where
    each item is {name, risk, synopsis, solution, hosts:[...]}, sorted by severity."""
    import csv as _csv
    try:
        with open(csv_path, newline="", encoding="utf-8-sig") as fh:
            reader = _csv.DictReader(fh)
            cols = _csv_column_map(reader.fieldnames)
            rows = list(reader)
    except (OSError, UnicodeError, _csv.Error) as exc:
        return [], {"error": str(exc)}

    if "name" not in cols or "risk" not in cols:
        return [], {"error": "Name/Risk columns not found",
                    "columns": list(rows[0].keys()) if rows else []}

    grouped: dict[str, dict] = {}
    order: list[str] = []
    kept = skipped = 0
    for row in rows:
        name = (row.get(cols["name"]) or "").strip()
        risk = (row.get(cols["risk"]) or "").strip()
        if not name:
            continue
        if risk.lower() not in VA_ALLOWED:
            skipped += 1
            continue
        kept += 1
        host = (row.get(cols["host"]) or "").strip() if "host" in cols else ""
        port = (row.get(cols["port"]) or "").strip() if "port" in cols else ""
        url = f"{host}:{port}" if host and port and port not in ("0", "") else host

        if name not in grouped:
            grouped[name] = {
                "name": name, "risk": risk,
                "synopsis": (row.get(cols["synopsis"]) or "").strip() if "synopsis" in cols else "",
                "solution": (row.get(cols["solution"]) or "").strip() if "solution" in cols else "",
                "hosts": [],
            }
            order.append(name)
        entry = grouped[name]
        if VA_SEVERITY_RANK.get(risk.lower(), 9) < VA_SEVERITY_RANK.get(entry["risk"].lower(), 9):
            entry["risk"] = risk                          # keep the most severe
        if url and url not in entry["hosts"]:
            entry["hosts"].append(url)

    items = [grouped[n] for n in order]
    items.sort(key=lambda e: (VA_SEVERITY_RANK.get(e["risk"].lower(), 9), e["name"].lower()))
    return items, {"rows": len(rows), "kept": kept, "skipped": skipped,
                   "groups": len(items), "columns": cols}


def get_va_segments(doc) -> list[list]:
    """Each 4.x block as the list of <w:body> children spanning its H2 through the
    element before the next H2/H1, within the Vulnerability Analysis section."""
    body = doc.element.body
    children = list(body)
    start_i = None
    for i, c in enumerate(children):
        if c.tag == qn("w:p") and heading_level(Paragraph(c, doc)) == 1 \
                and Paragraph(c, doc).text.strip() == VA_SECTION_TITLE:
            start_i = i
            break
    if start_i is None:
        return []
    end_i = len(children)
    for j in range(start_i + 1, len(children)):
        c = children[j]
        if c.tag == qn("w:p") and heading_level(Paragraph(c, doc)) == 1:
            end_i = j
            break
    segments = []
    current = None
    for c in children[start_i + 1:end_i]:
        if c.tag == qn("w:p") and heading_level(Paragraph(c, doc)) == 2:
            current = [c]
            segments.append(current)
        elif current is not None:
            current.append(c)
    return segments


def _va_block_core(segment, doc) -> list:
    """The meaningful part of a 4.x block: H2 through the first value paragraph
    after the 'Recommendation' H4 (drops the long page-fill blank run)."""
    core = []
    saw_rec = False
    for el in segment:
        core.append(el)
        if el.tag == qn("w:p"):
            p = Paragraph(el, doc)
            lvl = heading_level(p)
            if saw_rec and lvl is None:
                break
            if lvl == 4 and p.text.strip().lower() == "recommendation":
                saw_rec = True
    return core


def _set_page_break_before(p_element) -> None:
    pPr = p_element.find(qn("w:pPr"))
    if pPr is None:
        pPr = OxmlElement("w:pPr")
        p_element.insert(0, pPr)
    if pPr.find(qn("w:pageBreakBefore")) is None:
        pPr.insert(0, OxmlElement("w:pageBreakBefore"))


def expand_va_blocks(doc, count: int) -> tuple[bool, str]:
    """Clone the single template 4.1 block into `count` blocks, each starting on
    its own page (like the 7.1.x finding pages)."""
    segments = get_va_segments(doc)
    if not segments:
        return False, "no 'Vulnerability Analysis' block found"
    _set_page_break_before(segments[0][0])           # vuln #1 on its own page
    if count <= 1:
        return True, "1 block"

    core = _va_block_core(segments[0], doc)
    anchor = core[-1]
    for _ in range(count - 1):
        clones = [deepcopy(el) for el in core]
        for el in clones:
            strip_bookmarks(el)                      # no duplicate TOC bookmarks
        _set_page_break_before(clones[0])
        for el in clones:
            anchor.addnext(el)
            anchor = el
    return True, f"{count} blocks"


def _va_section_h4s(segment, doc) -> dict:
    """Field label (lower-case) -> its H4 paragraph element within a block."""
    out = {}
    for el in segment:
        if el.tag == qn("w:p"):
            p = Paragraph(el, doc)
            if heading_level(p) == 4:
                out[p.text.strip().lower()] = el
    return out


def _va_value_paragraph(h4_element, doc):
    """First Normal (non-heading) paragraph following an H4, or None."""
    nxt = h4_element.getnext()
    while nxt is not None:
        if nxt.tag == qn("w:p"):
            p = Paragraph(nxt, doc)
            return None if heading_level(p) is not None else p
        if nxt.tag == qn("w:tbl"):
            return None
        nxt = nxt.getnext()
    return None


def _set_paragraph_lines(value_para: Paragraph, lines) -> None:
    """Put `lines` into a value paragraph: the first line in place, any extra lines
    as new paragraphs cloned from it (so the paragraph style is preserved)."""
    lines = [ln for ln in (lines or []) if ln]
    if not lines:
        set_text_preserving_breaks(value_para, "")
        return
    set_text_preserving_breaks(value_para, lines[0])
    anchor = value_para._p
    parent = value_para._parent
    for extra in lines[1:]:
        clone = deepcopy(value_para._p)
        strip_bookmarks(clone)
        anchor.addnext(clone)
        set_text_preserving_breaks(Paragraph(clone, parent), extra)
        anchor = clone


def populate_va_blocks(doc, va_items) -> int:
    """Fill each 4.x block's H2 + Risk Factor / Discovered URL(s) / Synopsis /
    Recommendation from the grouped CSV findings."""
    written = 0
    for index, segment in enumerate(get_va_segments(doc)):
        if index >= len(va_items):
            break
        item = va_items[index]
        set_text_preserving_breaks(Paragraph(segment[0], doc), item["name"])
        h4s = _va_section_h4s(segment, doc)
        field_lines = {
            "risk factor": [item["risk"]],
            "discovered impacted url(s)": item["hosts"] or ["N/A"],
            "synopsis": _as_lines(item["synopsis"]),
            "recommendation": _as_lines(item["solution"]),
        }
        for label, lines in field_lines.items():
            h4 = h4s.get(label)
            if h4 is None:
                continue
            value_para = _va_value_paragraph(h4, doc)
            if value_para is not None:
                _set_paragraph_lines(value_para, lines)
        written += 1
    return written


def find_va_table(doc):
    """The Section-4 table: 4 columns Sr. No. | Vulnerability | Risk | Recommendation."""
    want = ["sr. no.", "vulnerability", "risk", "recommendation"]
    for table in doc.tables:
        if len(table.columns) == 4:
            header = [c.text.strip().lower() for c in table.rows[0].cells[:4]]
            if header == want:
                return table
    return None


def populate_va_table(doc, va_items) -> int:
    """One row per vulnerability: Sr. No., Vulnerability, Risk, Recommendation."""
    table = find_va_table(doc)
    if table is None:
        return 0
    tbl = table._tbl
    rows = table.rows
    proto = None
    for row in rows[1:]:
        if len(row._tr.findall(qn("w:tc"))) == 4:
            proto = deepcopy(row._tr)
            break
    if proto is None:
        proto = deepcopy(rows[0]._tr)
    for row in rows[1:]:                              # clear template's empty rows
        tbl.remove(row._tr)

    anchor = rows[0]._tr
    written = 0
    for index, item in enumerate(va_items):
        new_tr = deepcopy(proto)
        cells = new_tr.findall(qn("w:tc"))
        if len(cells) >= 4:
            _tc_set_text(cells[0], str(index + 1))
            _tc_set_text(cells[1], item["name"])
            _tc_set_text(cells[2], item["risk"])
            _tc_set_lines(cells[3], _as_lines(item["solution"]))
        anchor.addnext(new_tr)
        anchor = new_tr
        written += 1
    return written


def import_vulnerability_analysis(doc, base_dir: Path) -> dict:
    """If a Nessus-style template.csv sits next to the script, import its findings
    into Section 4: clone/fill the 4.x blocks and fill the Vulnerability Analysis
    table.  Independent of the manual 7.1 finding flow."""
    csv_path = base_dir / VA_CSV_FILENAME
    if not csv_path.exists():
        return {"present": False}
    items, meta = read_va_findings(csv_path)
    if meta.get("error"):
        return {"present": True, "error": meta["error"], "columns": meta.get("columns")}
    if not items:
        return {"present": True, "groups": 0, "rows": meta.get("rows", 0),
                "skipped": meta.get("skipped", 0)}

    expand_va_blocks(doc, len(items))
    blocks = populate_va_blocks(doc, items)
    table_rows = populate_va_table(doc, items)
    return {"present": True, "groups": len(items), "blocks": blocks,
            "table_rows": table_rows, "rows": meta.get("rows", 0),
            "kept": meta.get("kept", 0), "skipped": meta.get("skipped", 0),
            "items": items}


def ask_kb_decisions(kb: dict, vuln_names: list[str]) -> dict[str, bool]:
    """For each distinct vuln the KB already knows, ask whether to auto-populate."""
    decisions: dict[str, bool] = {}
    for name in dict.fromkeys(vuln_names):
        entry = kb_lookup(kb, name)
        if not entry:
            continue
        have = [label for label, key in (("Impact", "impact"),
                                         ("Recommendation", "recommendation"),
                                         ("Evidence", "evidence")) if entry.get(key)]
        if have:
            decisions[name] = ask_yes_no(
                f"KB has {', '.join(have)} for '{name}'. Auto-populate?")
    return decisions


def assemble_report(doc, base_dir: Path, vuln_count: int, vuln_names: list[str],
                    image_groups, kb: dict, decisions: dict[str, bool]) -> dict:
    """Apply every content change to the one open document, in order.  No saving
    and no client-name replacement happen here - that is the final step."""
    ok, message = expand_finding_structural(doc, vuln_count)
    if not ok:
        # Section 4 (CSV) is independent of the 7.1 flow - still try it.
        va = import_vulnerability_analysis(doc, base_dir)
        strip_orphan_bookmarks(doc)
        return {"ok": False, "message": message, "va": va}

    titled = set_finding_titles(doc, vuln_names)

    descriptions = []
    for name in vuln_names:
        entry = kb_lookup(kb, name)
        descriptions.append(entry["evidence"]
                            if decisions.get(name) and entry and entry.get("evidence")
                            else [])

    slots, images_inserted, figures = insert_poc_named(doc, image_groups, descriptions)
    impact_n, rec_n = apply_kb_impact_recommendation(doc, vuln_names, kb, decisions)
    owasp = populate_owasp(doc, vuln_names)
    summary_n = populate_key_findings_summary(doc, collect_key_findings_entries(doc))
    ids = resequence_finding_ids(doc)
    hls_n = populate_high_level_summary(doc, vuln_names)
    krec_n = populate_recommendation_tables(doc, vuln_names,
                                            collect_finding_recommendations(doc))
    va = import_vulnerability_analysis(doc, base_dir)   # Section 4 from template.csv
    strip_orphan_bookmarks(doc)            # keep the package valid for Word

    return {"ok": True, "message": message, "titled": titled, "slots": slots,
            "images": images_inserted, "figures": figures, "impact": impact_n,
            "rec": rec_n, "summary": summary_n, "ids": ids, "hls": hls_n,
            "krec": krec_n, "owasp": owasp, "va": va}


def finalize_with_client_name(doc, template: Path, client_name: str):
    """The LAST change: replace the client name across every part (body, headers,
    footers, text boxes, properties) and write the single output file - all from
    one in-memory buffer, so only one .docx is ever produced."""
    strip_orphan_bookmarks(doc)
    buffer = io.BytesIO()
    doc.save(buffer)

    old_client = detect_existing_client(template) or DEFAULT_OLD_CLIENT
    output_path = unique_output_path(template, client_name)

    buffer.seek(0)
    replacements = update_client_name(buffer, output_path, old_client, client_name)
    if not replacements and old_client != DEFAULT_OLD_CLIENT:
        buffer.seek(0)
        replacements = update_client_name(buffer, output_path,
                                          DEFAULT_OLD_CLIENT, client_name)
        old_client = DEFAULT_OLD_CLIENT
    return output_path, old_client, sum(replacements.values())


def _print_va(va: dict | None) -> None:
    if not va or not va.get("present"):
        return
    if va.get("error"):
        cols = va.get("columns")
        extra = f"  (columns seen: {', '.join(cols)})" if cols else ""
        print(f"Sec. 4 VA: {VA_CSV_FILENAME} found but skipped - {va['error']}.{extra}")
        return
    if not va.get("groups"):
        print(f"Sec. 4 VA: {VA_CSV_FILENAME} found - 0 qualifying findings "
              f"({va.get('skipped', 0)} Info/None row(s) excluded).")
        return
    print(f"Sec. 4 VA: {va['groups']} vuln(s) from {VA_CSV_FILENAME} -> "
          f"{va['blocks']} block(s) + {va['table_rows']} table row(s); "
          f"{va['kept']} row(s) kept, {va['skipped']} excluded (Info/None).")
    for i, item in enumerate(va.get("items", [])):
        hosts = len(item.get("hosts", []))
        print(f"           4.{i + 1} {item['name'][:48]}  [{item['risk']}]  "
              f"{hosts} host(s)")


def print_assembly_report(stats: dict, vuln_names, image_groups, decisions, unmatched) -> None:
    if not stats.get("ok"):
        print(f"Findings : SKIPPED - {stats['message']}.")
        _print_va(stats.get("va"))
        return
    print(f"Findings : {stats['message']}; {stats['titled']} heading(s) named, "
          f"{stats['images']} image(s) placed across {stats['slots']} finding(s), "
          f"figures 1-{stats['figures']}, {stats['ids']} Finding ID(s) sequenced.")
    print(f"KB fill  : {stats['impact']} Impact, {stats['rec']} Recommendation "
          f"section(s) auto-populated; {stats['summary']} Key Findings Summary "
          "entr(y/ies) written.")
    print(f"Summary  : {stats['hls']} High Level Summary row(s) + {stats['krec']} Key "
          "Recommendations row(s) filled (Finding IDs hyperlinked).")
    _print_va(stats.get("va"))

    owasp_by_index = {i: code for i, (_, code) in enumerate(stats["owasp"])}
    for index, name in enumerate(vuln_names):
        n = len(image_groups[index]) if index < len(image_groups) else 0
        code = owasp_by_index.get(index)
        cat = f"{code}:2025 {OWASP_TOP10_2025[code][0]}" if code else "UNCLASSIFIED"
        auto = " [KB]" if decisions.get(name) else ""
        print(f"           7.1.{index + 1} {name}  [VAPT-{index + 1:03d}]  "
              f"{n} image(s)  -> {cat}{auto}")
    if unmatched:
        print(f"           {len(unmatched)} image(s) matched no vuln name "
              "(check filenames): " + ", ".join(p.name for p in unmatched[:6])
              + (" ..." if len(unmatched) > 6 else ""))
    if any(code is None for _, code in stats["owasp"]):
        print("           Some vulns were UNCLASSIFIED - add a keyword to "
              "OWASP_RULES at the top of the script.")
    print("           (7.1.x heading numbers refresh when Word opens the file.)")


def build(watch: bool = True) -> int:
    base_dir = Path(__file__).resolve().parent

    # 1. Locate the template and PoC images.
    try:
        template = find_template_docx(base_dir)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"ERROR: {exc}")
        return 1
    print(f"Template : {template.name}")
    poc_dir = find_poc_folder(base_dir)
    if poc_dir:
        total_images = sum(1 for p in poc_dir.rglob("*") if is_image(p))
        print(f"PoC folder: {poc_dir.name}  ({total_images} image(s))")
    else:
        print("PoC folder: none found - findings will have no screenshots.")

    # 2. Ask the user for the inputs.
    client_name = ask_client_name()
    vuln_count = ask_vuln_count(None)
    vuln_names = ask_vuln_names(vuln_count)
    image_groups, unmatched = match_images_by_name(poc_dir, vuln_names)

    # 3. Knowledge base: learn from past reports, then decide what to auto-fill.
    kb_path = base_dir / KB_FILENAME
    kb = load_kb(kb_path)
    learned = auto_learn(base_dir, kb)
    if learned:
        save_kb(kb_path, kb)
        seen = sorted(set(learned))
        print(f"KB       : learned/updated {len(seen)} vuln(s) from prior reports: "
              + ", ".join(seen[:8]) + (" ..." if len(seen) > 8 else ""))
    decisions = ask_kb_decisions(kb, vuln_names)

    # 4. Assemble the whole report on a single document (no save yet).
    doc = Document(str(template))
    stats = assemble_report(doc, base_dir, vuln_count, vuln_names, image_groups, kb, decisions)
    print_assembly_report(stats, vuln_names, image_groups, decisions, unmatched)

    # 5. LAST change: apply the client name, then write the one output file.
    output_path, old_client, total = finalize_with_client_name(doc, template, client_name)
    if total:
        print(f"Client   : '{old_client}' -> '{client_name}' ({total} replacement(s))")
    else:
        print(f"Client   : no occurrences of '{old_client}' found - name unchanged.")
    print(f"\nDone. Saved: {output_path.name}")

    # 6. Open the finished report and keep it in sync as you edit.
    if watch:
        watch_and_sync(output_path)
    else:
        open_report(output_path)
    return 0


def watch_main(argv: list[str]) -> int:
    """`python report_builder.py watch [report.docx]` - open a report and keep
    1.2 in sync as you edit Evidence (defaults to the newest SFC report)."""
    base_dir = Path(__file__).resolve().parent
    if argv:
        path = Path(argv[0]).expanduser()
        if not path.is_absolute():
            path = base_dir / path
    else:
        reports = sorted(base_dir.glob("SFC-VAPT-v-*.docx"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
        reports = [p for p in reports if not p.name.startswith("~$")]
        if not reports:
            print("No SFC-VAPT-v-*.docx report found to watch.")
            return 1
        path = reports[0]
    if not path.exists():
        print(f"Report not found: {path}")
        return 1
    print(f"Report   : {path.name}")
    watch_and_sync(path)
    return 0


def learn_main() -> int:
    """`python report_builder.py learn` - harvest Impact/Recommendation/Evidence
    from every filled report in the folder into the KB, then exit."""
    base_dir = Path(__file__).resolve().parent
    kb_path = base_dir / KB_FILENAME
    kb = load_kb(kb_path)
    changed = auto_learn(base_dir, kb)
    if changed:
        save_kb(kb_path, kb)
        print(f"KB updated ({kb_path.name}): " + ", ".join(sorted(set(changed))))
    else:
        print("No new Impact/Recommendation/Evidence content found to learn.")
    print(f"KB now holds {len(kb)} vulnerability entr(y/ies).")
    return 0


def main() -> int:
    try:
        args = [a for a in sys.argv[1:]]
        if args and args[0].lower() == "learn":
            return learn_main()
        if args and args[0].lower() == "watch":
            return watch_main(args[1:])
        watch = "--no-watch" not in args
        return build(watch=watch)
    except KeyboardInterrupt:
        print("\nStopped watching. The report is saved; 1.2 is synced up to the "
              "last successful save.")
        return 0
    except Exception as exc:
        print(f"\nERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
