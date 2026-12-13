"""Zero-dependency RSS 2.0, Atom 1.0, and RDF feed parser with CVE extraction."""

from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
DOCTYPE_RE = re.compile(r"<!DOCTYPE[^>]*?(?:\[[\s\S]*?\]\s*)?>", re.IGNORECASE)
ENTITY_RE = re.compile(r"<!ENTITY[^>]*>", re.IGNORECASE)


@dataclass
class ParsedFeedItem:
    guid: str
    title: str
    link: str
    summary: str
    published_at: str | None
    cve_ids: list[str]


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1].lower()
    return tag.lower()


def _clean_text(raw: str | None, max_len: int = 400) -> str:
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    stripped = TAG_RE.sub(" ", unescaped)
    normalized = WS_RE.sub(" ", stripped).strip()
    if len(normalized) > max_len:
        return normalized[: max_len - 3].rstrip() + "..."
    return normalized


def _parse_date(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except (TypeError, ValueError):
        pass

    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except ValueError:
        return None


def extract_cves(*texts: str) -> list[str]:
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        for match in CVE_RE.findall(text):
            found.add(match.upper())
    return sorted(found)


def _child_text(elem: ET.Element, names: tuple[str, ...]) -> str:
    for child in elem:
        if _local_name(child.tag) in names:
            text = "".join(child.itertext()).strip()
            if text:
                return text
    return ""


def _safe_http_link(raw: str | None) -> str:
    candidate = (raw or "").strip()
    if candidate.lower().startswith(("http://", "https://")):
        return candidate[:1000]
    return ""


def _atom_link(entry: ET.Element) -> str:
    fallback = ""
    for child in entry:
        if _local_name(child.tag) == "link":
            href = (child.attrib.get("href") or "").strip()
            rel = (child.attrib.get("rel") or "alternate").lower()
            if href:
                if rel == "alternate":
                    return href
                if not fallback:
                    fallback = href
            text = (child.text or "").strip()
            if text and not fallback:
                fallback = text
    return fallback


def parse_feed(xml_text: str, max_items: int = 100) -> list[ParsedFeedItem]:
    if not xml_text or not xml_text.strip():
        return []

    sanitized = DOCTYPE_RE.sub("", xml_text)
    sanitized = ENTITY_RE.sub("", sanitized)

    root = ET.fromstring(sanitized)
    root_name = _local_name(root.tag)
    items: list[ParsedFeedItem] = []

    if root_name == "feed":
        # Atom 1.0
        for entry in root:
            if _local_name(entry.tag) != "entry":
                continue
            title = _clean_text(_child_text(entry, ("title",)), max_len=240) or "Untitled Advisory"
            raw_link = _atom_link(entry)
            link = _safe_http_link(raw_link)
            guid = _child_text(entry, ("id",)) or raw_link or title
            raw_summary = _child_text(entry, ("summary", "content"))
            summary = _clean_text(raw_summary, max_len=400)
            pub = _parse_date(_child_text(entry, ("published", "updated")))
            cves = extract_cves(title, raw_summary, raw_link)
            items.append(
                ParsedFeedItem(
                    guid=guid[:500],
                    title=title,
                    link=link,
                    summary=summary,
                    published_at=pub,
                    cve_ids=cves,
                )
            )
            if len(items) >= max_items:
                break
        return items

    # RSS 2.0 or RDF
    candidate_nodes: list[ET.Element] = []
    for child in root:
        cname = _local_name(child.tag)
        if cname == "channel":
            for sub in child:
                if _local_name(sub.tag) == "item":
                    candidate_nodes.append(sub)
        elif cname == "item":
            candidate_nodes.append(child)

    for node in candidate_nodes[:max_items]:
        title = _clean_text(_child_text(node, ("title",)), max_len=240) or "Untitled Advisory"
        raw_link = _child_text(node, ("link",))
        link = _safe_http_link(raw_link)
        guid = _child_text(node, ("guid",)) or raw_link or title
        raw_desc = _child_text(node, ("encoded", "description", "summary"))
        summary = _clean_text(raw_desc, max_len=400)
        pub = _parse_date(_child_text(node, ("pubdate", "date", "published", "updated")))
        cves = extract_cves(title, raw_desc, raw_link)
        items.append(
            ParsedFeedItem(
                guid=guid[:500],
                title=title,
                link=link,
                summary=summary,
                published_at=pub,
                cve_ids=cves,
            )
        )

    return items
