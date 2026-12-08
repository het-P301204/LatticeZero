# ruff: noqa: E501
"""PDF report generation (ReportLab platypus, built-in Helvetica, light theme).

Reports never contain private keys, secrets, plaintext or file contents: every string passes through
``esc`` which redacts PEM private-key blocks before it reaches the document.
"""

from __future__ import annotations

import io
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from .. import APP_NAME, SCANNER_VERSION, __version__

INK = colors.HexColor("#14121F")
VIOLET = colors.HexColor("#6D3BE8")
VIOLET_TINT = colors.HexColor("#F1ECFE")
MUTED = colors.HexColor("#5B5870")
RULE = colors.HexColor("#DAD6E6")
ZEBRA = colors.HexColor("#F8F7FC")
TAGLINE = "Post-quantum security, measured — not imagined."

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLORS = {
    "critical": colors.HexColor("#B42318"),
    "high": colors.HexColor("#C4320A"),
    "medium": colors.HexColor("#A15C07"),
    "low": colors.HexColor("#067647"),
    "info": colors.HexColor("#475467"),
}
BAND_COLORS = [colors.HexColor(c) for c in ("#E5B4AE", "#EBCBA3", "#EFE0A0", "#BFDDB0", "#8CCB9B")]
BAND_RANGES = [(0, 24), (25, 49), (50, 74), (75, 89), (90, 100)]

PAGE_W, PAGE_H = A4
MARGIN_X = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S
)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


# One value never needs more than this in a report. A longer one (e.g. a certificate subject a
# scanned site made huge) would not fit a table cell on one page and abort the whole PDF.
MAX_FIELD_CHARS = 1000


def esc(value: Any) -> str:
    """Redact private-key blocks, strip control characters, cap the length and XML-escape for
    Paragraph markup."""
    text = "" if value is None else str(value)
    text = _PRIVATE_KEY_RE.sub("[redacted]", text)
    text = _CTRL_RE.sub("", text)
    if len(text) > MAX_FIELD_CHARS:
        text = f"{text[:MAX_FIELD_CHARS]}… [{len(text) - MAX_FIELD_CHARS:,} more characters omitted]"
    return escape(text)


def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle(
        "base", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, alignment=TA_LEFT
    )
    return {
        "body": base,
        "small": ParagraphStyle("small", parent=base, fontSize=8, leading=10.5, textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.3, leading=10.8, wordWrap="CJK"),
        "cellb": ParagraphStyle(
            "cellb", parent=base, fontSize=8.3, leading=10.8, fontName="Helvetica-Bold", wordWrap="CJK"
        ),
        "head": ParagraphStyle(
            "head", parent=base, fontSize=8.3, leading=10.8, fontName="Helvetica-Bold", textColor=colors.white
        ),
        "chip": ParagraphStyle(
            "chip",
            parent=base,
            fontSize=7.6,
            leading=9.5,
            fontName="Helvetica-Bold",
            textColor=colors.white,
            alignment=1,
        ),
        "h1": ParagraphStyle(
            "h1",
            parent=base,
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=19,
            spaceBefore=14,
            spaceAfter=6,
            textColor=INK,
            keepWithNext=1,
        ),
        "h2": ParagraphStyle(
            "h2",
            parent=base,
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=15,
            spaceBefore=10,
            spaceAfter=4,
            textColor=VIOLET,
            keepWithNext=1,
        ),
        "h3": ParagraphStyle(
            "h3",
            parent=base,
            fontName="Helvetica-Bold",
            fontSize=9.8,
            leading=13,
            spaceBefore=8,
            spaceAfter=2,
            textColor=INK,
            keepWithNext=1,
        ),
        "bullet": ParagraphStyle("bullet", parent=base, leftIndent=12, bulletIndent=2, spaceAfter=2),
    }


ST = _styles()


# ----------------------------------------------------------------------------------------------
# Page furniture
# ----------------------------------------------------------------------------------------------


def draw_wordmark(c: rl_canvas.Canvas, x: float, y: float, size: float) -> None:
    c.setFont("Helvetica-Bold", size)
    c.setFillColor(INK)
    c.drawString(x, y, "Lattice")
    w = stringWidth("Lattice", "Helvetica-Bold", size)
    c.setFillColor(VIOLET)
    c.drawString(x + w, y, "Zero")


class NumberedCanvas(rl_canvas.Canvas):
    """Two-pass canvas so the footer can print "Page X of Y"."""

    footer_left = ""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved: list[dict] = []

    def showPage(self) -> None:
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            if self._pageNumber > 1:
                self._footer(total)
            super().showPage()
        super().save()

    def _footer(self, total: int) -> None:
        self.setStrokeColor(RULE)
        self.setLineWidth(0.5)
        self.line(MARGIN_X, 14 * mm, PAGE_W - MARGIN_X, 14 * mm)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(MUTED)
        self.drawString(MARGIN_X, 10 * mm, self.footer_left[:110])
        self.drawRightString(PAGE_W - MARGIN_X, 10 * mm, f"Page {self._pageNumber} of {total}")


def _make_canvas_cls(footer_left: str) -> type[NumberedCanvas]:
    return type("LZCanvas", (NumberedCanvas,), {"footer_left": footer_left})


class ReportDoc(BaseDocTemplate):
    def __init__(
        self, buf: io.BytesIO, title: str, header_right: str, cover: dict, *, compress: bool
    ) -> None:
        super().__init__(
            buf,
            pagesize=A4,
            leftMargin=MARGIN_X,
            rightMargin=MARGIN_X,
            topMargin=22 * mm,
            bottomMargin=20 * mm,
            title=title,
            author=APP_NAME,
            subject="Post-quantum security report",
            creator=f"{APP_NAME} {__version__}",
            pageCompression=1 if compress else 0,
        )
        self.header_right = header_right
        self.cover = cover
        cover_frame = Frame(MARGIN_X, 20 * mm, CONTENT_W, 40 * mm, id="cover")
        body_frame = Frame(MARGIN_X, 20 * mm, CONTENT_W, PAGE_H - 42 * mm, id="body")
        self.addPageTemplates(
            [
                PageTemplate(id="cover", frames=[cover_frame], onPage=self._cover_page),
                PageTemplate(id="body", frames=[body_frame], onPage=self._body_page),
            ]
        )

    def _body_page(self, c: rl_canvas.Canvas, _doc: Any) -> None:
        draw_wordmark(c, MARGIN_X, PAGE_H - 13 * mm, 11)
        c.setFont("Helvetica", 8)
        c.setFillColor(MUTED)
        c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 13 * mm, self.header_right)
        c.setStrokeColor(VIOLET)
        c.setLineWidth(1)
        c.line(MARGIN_X, PAGE_H - 16 * mm, PAGE_W - MARGIN_X, PAGE_H - 16 * mm)

    def _cover_page(self, c: rl_canvas.Canvas, _doc: Any) -> None:
        cv = self.cover
        c.setFillColor(VIOLET)
        c.rect(0, PAGE_H - 8 * mm, PAGE_W, 8 * mm, stroke=0, fill=1)
        draw_wordmark(c, MARGIN_X, PAGE_H - 45 * mm, 34)
        c.setFont("Helvetica", 11)
        c.setFillColor(MUTED)
        c.drawString(MARGIN_X, PAGE_H - 54 * mm, TAGLINE)
        c.setStrokeColor(VIOLET)
        c.setLineWidth(2)
        c.line(MARGIN_X, PAGE_H - 62 * mm, MARGIN_X + 40 * mm, PAGE_H - 62 * mm)
        y = PAGE_H - 90 * mm
        c.setFillColor(INK)
        c.setFont("Helvetica-Bold", 26)
        for line in simpleSplit(cv["title"], "Helvetica-Bold", 26, CONTENT_W):
            c.drawString(MARGIN_X, y, line)
            y -= 32
        c.setFont("Helvetica", 12)
        c.setFillColor(MUTED)
        for line in simpleSplit(cv.get("subtitle", ""), "Helvetica", 12, CONTENT_W):
            c.drawString(MARGIN_X, y, line)
            y -= 16
        y -= 18
        for label, value in cv["details"]:
            c.setFont("Helvetica-Bold", 9)
            c.setFillColor(MUTED)
            c.drawString(MARGIN_X, y, label.upper())
            c.setFont("Helvetica", 11)
            c.setFillColor(INK)
            lines = simpleSplit(esc_plain(value), "Helvetica", 11, CONTENT_W - 45 * mm)
            for i, line in enumerate(lines[:3]):
                c.drawString(MARGIN_X + 42 * mm, y - i * 14, line)
            y -= 14 * max(1, min(3, len(lines))) + 8
        c.setFont("Helvetica", 7.8)
        c.setFillColor(MUTED)
        for i, line in enumerate(simpleSplit(cv.get("note", ""), "Helvetica", 7.8, CONTENT_W)):
            c.drawString(MARGIN_X, 16 * mm - i * 10, line)


def esc_plain(value: Any) -> str:
    """Redacted plain text (no XML escaping) for direct canvas drawing."""
    text = _PRIVATE_KEY_RE.sub("[redacted]", "" if value is None else str(value))
    return _CTRL_RE.sub("", text)


# ----------------------------------------------------------------------------------------------
# Flowable helpers
# ----------------------------------------------------------------------------------------------


def P(text: Any, style: str = "body") -> Paragraph:
    return Paragraph(esc(text), ST[style])


def PM(markup: str, style: str = "body") -> Paragraph:
    """Paragraph from trusted markup (callers escape dynamic values with ``esc``)."""
    return Paragraph(markup, ST[style])


def bullets(items: Sequence[Any]) -> list[Flowable]:
    return [Paragraph(esc(i), ST["bullet"], bulletText="•") for i in items]


def data_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    widths: Sequence[float],
    *,
    bold_first: bool = False,
    extra: Sequence[tuple] = (),
) -> Table:
    """Table with a repeating header row; rows split across pages. Cells may be str or Flowable."""

    def cell(v: Any, first: bool) -> Any:
        if isinstance(v, Flowable):
            return v
        return Paragraph(esc(v), ST["cellb" if (first and bold_first) else "cell"])

    data = [[Paragraph(esc(h), ST["head"]) for h in headers]]
    for r in rows:
        data.append([cell(v, i == 0) for i, v in enumerate(r)])
    total = sum(widths)
    t = Table(data, colWidths=[w / total * CONTENT_W for w in widths], repeatRows=1, splitByRow=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), INK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]),
    ]
    t.setStyle(TableStyle(style + list(extra)))
    return t


def kv_table(rows: Sequence[tuple[str, Any]]) -> Table:
    data = [
        [Paragraph(esc(k), ST["cellb"]), Paragraph(esc(v if v not in (None, "") else "—"), ST["cell"])]
        for k, v in rows
    ]
    t = Table(data, colWidths=[0.28 * CONTENT_W, 0.72 * CONTENT_W], splitByRow=1)
    t.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
                ("BACKGROUND", (0, 0), (0, -1), VIOLET_TINT),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    return t


def chip(label: str, color: colors.Color) -> Table:
    t = Table([[Paragraph(esc(label.upper()), ST["chip"])]], colWidths=[17 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


def sev_chip(severity: str) -> Table:
    return chip(severity, SEVERITY_COLORS.get(severity, SEVERITY_COLORS["info"]))


def sev_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


class ScoreGauge(Flowable):
    """Readiness score on a five-band scale plus a coverage bar (drawn, not an image)."""

    def __init__(self, score: int | None, coverage: int | None, band_label: str | None) -> None:
        super().__init__()
        self.score, self.coverage, self.band_label = score, coverage, band_label
        self.width, self.height = CONTENT_W, 40 * mm

    def wrap(self, *_: Any) -> tuple[float, float]:
        return self.width, self.height

    def draw(self) -> None:
        c = self.canv
        bar_x, bar_w, bar_h = 0, self.width, 7 * mm
        top = self.height
        c.setFont("Helvetica-Bold", 30)
        c.setFillColor(INK)
        score_txt = "n/a" if self.score is None else str(self.score)
        c.drawString(0, top - 11 * mm, score_txt)
        sw = stringWidth(score_txt, "Helvetica-Bold", 30)
        c.setFont("Helvetica", 11)
        c.setFillColor(MUTED)
        c.drawString(sw + 3, top - 11 * mm, "/ 100")
        c.setFont("Helvetica-Bold", 11)
        c.setFillColor(VIOLET)
        c.drawRightString(self.width, top - 10 * mm, self.band_label or "")
        y = top - 22 * mm
        for (lo, hi), col in zip(BAND_RANGES, BAND_COLORS, strict=True):
            x0 = bar_x + bar_w * lo / 100
            x1 = bar_x + bar_w * (hi + 1) / 100
            c.setFillColor(col)
            c.rect(x0, y, x1 - x0, bar_h, stroke=0, fill=1)
            c.setFillColor(INK)
            c.setFont("Helvetica", 6.5)
            c.drawString(x0 + 1.5, y - 7, f"{lo}–{hi}")
        if self.score is not None:
            mx = bar_x + bar_w * min(100, max(0, self.score)) / 100
            c.setFillColor(INK)
            p = c.beginPath()
            p.moveTo(mx, y + bar_h + 1)
            p.lineTo(mx - 3, y + bar_h + 6)
            p.lineTo(mx + 3, y + bar_h + 6)
            p.close()
            c.drawPath(p, stroke=0, fill=1)
            c.setStrokeColor(INK)
            c.setLineWidth(1.5)
            c.line(mx, y - 1, mx, y + bar_h + 1)
        cy = y - 15 * mm
        c.setFont("Helvetica-Bold", 8.5)
        c.setFillColor(INK)
        c.drawString(0, cy + 7, f"Coverage: {'n/a' if self.coverage is None else str(self.coverage) + '%'}")
        c.setFillColor(RULE)
        c.rect(0, cy - 2, bar_w, 3, stroke=0, fill=1)
        if self.coverage is not None:
            c.setFillColor(VIOLET)
            c.rect(0, cy - 2, bar_w * min(100, max(0, self.coverage)) / 100, 3, stroke=0, fill=1)


def fmt_num(v: Any) -> str:
    if v is None:
        return "—"
    if isinstance(v, int):
        return f"{v:,}"
    f = float(v)
    if f >= 1000:
        return f"{f:,.0f}"
    if f >= 100:
        return f"{f:.1f}"
    if f >= 1:
        return f"{f:.2f}"
    return f"{f:.4f}"


def fmt_ts(value: Any) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(value)


def now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _build(
    buf_title: str, header_right: str, footer_left: str, cover: dict, story: list[Flowable], compress: bool
) -> bytes:
    buf = io.BytesIO()
    doc = ReportDoc(buf, buf_title, header_right, cover, compress=compress)
    full = [NextPageTemplate("body"), PageBreak(), *story]
    doc.build(full, canvasmaker=_make_canvas_cls(footer_left))
    return buf.getvalue()


# ----------------------------------------------------------------------------------------------
# Static text
# ----------------------------------------------------------------------------------------------

STANDARDS = [
    ("FIPS 203 (ML-KEM)", "https://csrc.nist.gov/pubs/fips/203/final"),
    ("FIPS 204 (ML-DSA)", "https://csrc.nist.gov/pubs/fips/204/final"),
    ("FIPS 205 (SLH-DSA)", "https://csrc.nist.gov/pubs/fips/205/final"),
    (
        "NIST IR 8547 (initial public draft), Transition to Post-Quantum Cryptography Standards",
        "https://csrc.nist.gov/pubs/ir/8547/ipd",
    ),
    (
        "NIST SP 800-52 Rev. 2, Guidelines for the Selection, Configuration, and Use of TLS Implementations",
        "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
    ),
    (
        "RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3",
        "https://www.rfc-editor.org/rfc/rfc8446",
    ),
    ("RFC 8996, Deprecating TLS 1.0 and TLS 1.1", "https://www.rfc-editor.org/rfc/rfc8996"),
    (
        "draft-ietf-tls-ecdhe-mlkem, Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3",
        "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
    ),
]

BASE_LIMITATIONS = [
    "The assessment observes only what a TLS client can see from outside: negotiated parameters, certificates and "
    "HTTP response headers. It cannot see internal systems, application-layer cryptography, key management or "
    "data at rest.",
    "Public targets are usually fronted by a CDN or reverse proxy. Results describe that edge, not necessarily the "
    "origin server.",
    "Hybrid key exchange protects the confidentiality of the session key against future quantum attacks. It is "
    "not post-quantum authentication: certificates and signatures are assessed separately.",
    "The readiness score is a custom engineering assessment of externally observable TLS configuration. It is "
    "not a NIST compliance score and does not imply that a system is quantum-safe.",
    "Findings reflect a single point-in-time measurement; configuration, load balancing and network paths may "
    "give different results at other times.",
]

PQC_PHRASES = {
    "hybrid_confirmed": "A hybrid post-quantum key exchange group was negotiated with the server.",
    "classical_only": "Only classical key exchange was observed.",
    "hybrid_not_negotiated": "The server did not negotiate a hybrid post-quantum group when one was offered.",
    "connection_failed": "A TLS connection could not be established.",
    "inconclusive": "The probes did not give a conclusive answer about post-quantum key exchange.",
    "unsupported_test": "The post-quantum key exchange test could not be run against this target.",
}

METHODOLOGY = [
    "Target resolution and safety checks: the host is resolved, and only publicly routable addresses are "
    "contacted. The connection is pinned to the validated address with the host name as SNI.",
    "A series of TLS handshakes with different client configurations tests protocol versions (TLS 1.0 to 1.3) and "
    "hybrid key-exchange groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) against a classical "
    "baseline. Handshake sizes and times are measured from the real exchange.",
    "One HTTP HEAD request over TLS reads response headers such as Strict-Transport-Security. Redirects are not "
    "followed.",
    "Findings and the readiness score are deterministic functions of those observations. Each score category lists "
    "its checks; an unobservable check is reported as unknown and is excluded from coverage rather than counted as "
    "a failure.",
]


# ----------------------------------------------------------------------------------------------
# Scan report sections
# ----------------------------------------------------------------------------------------------


def _g(d: Any, *path: str, default: Any = None) -> Any:
    cur = d
    for p in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(p)
    return default if cur is None else cur


def _findings(scan: dict) -> list[dict]:
    return sorted(
        scan.get("findings") or [], key=lambda f: (sev_rank(f.get("severity", "")), f.get("id", ""))
    )


def sec_summary(scan: dict) -> list[Flowable]:
    findings = _findings(scan)
    r = scan.get("readiness") or {}
    out: list[Flowable] = [P("Executive summary", "h1")]
    host = scan.get("host") or scan.get("target")
    out.append(
        P(
            f"LatticeZero assessed the externally observable TLS configuration of {host}. "
            + PQC_PHRASES.get(scan.get("pqc_status", ""), "")
        )
    )
    group = _g(scan, "tls", "negotiated_group")
    if group:
        out.append(
            P(
                f"Negotiated key-exchange group: {group}. Negotiated protocol and cipher suite: "
                f"{_g(scan, 'tls', 'cipher_suite', default='not recorded')}."
            )
        )
    if r:
        out.append(
            P(
                f"Quantum-readiness score: {r.get('score')} out of {r.get('max_score', 100)} "
                f"({_g(r, 'band', 'label', default='band not recorded')}), with {r.get('coverage')}% of the "
                "scoring model observable. Unknown checks lower coverage, not the score."
            )
        )
    if findings:
        counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER}
        parts = [f"{n} {s}" for s, n in counts.items() if n]
        out.append(P(f"{len(findings)} finding(s) were recorded: " + ", ".join(parts) + "."))
    else:
        out.append(P("No findings were recorded."))
    out.append(
        P(
            "This summary describes observations of a single assessment. Hybrid key exchange is not "
            "post-quantum authentication, and the score is not a compliance rating.",
            "small",
        )
    )
    return out


def sec_scope(scan: dict) -> list[Flowable]:
    out: list[Flowable] = [P("Scope and methodology", "h1")]
    out.append(
        kv_table(
            [
                ("Target", scan.get("target")),
                ("Host", scan.get("host")),
                ("Port", scan.get("port")),
                ("Resolved address", scan.get("ip")),
                ("Assessment started", fmt_ts(scan.get("started_at") or scan.get("created_at"))),
                ("Assessment finished", fmt_ts(scan.get("finished_at"))),
                (
                    "Duration",
                    f"{fmt_num(scan.get('duration_ms'))} ms" if scan.get("duration_ms") is not None else None,
                ),
            ]
        )
    )
    out.append(Spacer(1, 6))
    out += bullets(METHODOLOGY)
    return out


def sec_readiness(scan: dict, with_checks: bool = True) -> list[Flowable]:
    r = scan.get("readiness") or {}
    out: list[Flowable] = [P("Readiness score and coverage", "h1")]
    if not r:
        return [*out, P("No readiness assessment is available for this scan.")]
    out.append(ScoreGauge(r.get("score"), r.get("coverage"), _g(r, "band", "label")))
    if _g(r, "band", "description"):
        out.append(P(_g(r, "band", "description")))
    out.append(Spacer(1, 4))
    cats = r.get("categories") or []
    out.append(
        data_table(
            ["Category", "Points", "Missing", "Unknown", "Confidence"],
            [
                [
                    c.get("name"),
                    f"{c.get('awarded')} / {c.get('max_points')}",
                    c.get("missing"),
                    c.get("unknown"),
                    c.get("confidence"),
                ]
                for c in cats
            ],
            [44, 14, 12, 12, 16],
            bold_first=True,
        )
    )
    if with_checks:
        for c in cats:
            out.append(P(f"{c.get('name')}", "h2"))
            if c.get("methodology"):
                out.append(P(c["methodology"], "small"))
            checks = c.get("checks") or []
            if checks:
                out.append(
                    data_table(
                        ["Check", "Status", "Points", "Detail"],
                        [
                            [
                                k.get("label"),
                                k.get("status"),
                                f"{k.get('awarded')} / {k.get('points')}",
                                k.get("detail"),
                            ]
                            for k in checks
                        ],
                        [28, 10, 10, 52],
                    )
                )
            if c.get("unknowns"):
                out.append(P("Unknown / not observable", "h3"))
                out += bullets(c["unknowns"])
    if r.get("disclaimer"):
        out += [Spacer(1, 6), P(r["disclaimer"], "small")]
    return out


def sec_tls(scan: dict) -> list[Flowable]:
    tls = scan.get("tls") or {}
    out: list[Flowable] = [P("TLS observations", "h1")]
    out.append(
        kv_table(
            [
                ("Negotiated group", tls.get("negotiated_group")),
                ("Classical baseline group", tls.get("classical_group")),
                ("Cipher suite", tls.get("cipher_suite")),
                ("PQC status", scan.get("pqc_status")),
            ]
        )
    )
    versions = tls.get("versions") or {}
    if versions:
        out += [
            P("Protocol versions", "h2"),
            data_table(["Version", "Result"], [[k, v] for k, v in versions.items()], [30, 70]),
        ]
    hg = tls.get("hybrid_groups") or {}
    if hg:
        out += [
            P("Hybrid group probes", "h2"),
            data_table(["Group", "Result"], [[k, v] for k, v in hg.items()], [50, 50]),
        ]
    cert = tls.get("certificate") or {}
    if cert:
        out += [
            P("Leaf certificate", "h2"),
            kv_table(
                [
                    ("Subject", cert.get("subject")),
                    ("Issuer", cert.get("issuer")),
                    (
                        "Public key",
                        f"{cert.get('public_key_algorithm')} {cert.get('public_key_bits') or ''} "
                        f"{cert.get('curve') or ''}".strip(),
                    ),
                    ("Signature algorithm", cert.get("signature_algorithm")),
                    ("Valid from", fmt_ts(cert.get("not_before"))),
                    ("Valid until", fmt_ts(cert.get("not_after"))),
                    ("Days remaining", cert.get("days_remaining")),
                    ("Post-quantum certificate", cert.get("is_pqc")),
                    ("SHA-256 fingerprint", cert.get("sha256")),
                    ("Subject alternative names", ", ".join(cert.get("san") or [])[:400]),
                ]
            ),
        ]
    chain = tls.get("chain") or []
    if chain:
        out += [
            P("Certificate chain", "h2"),
            data_table(
                ["Subject", "Issuer", "Key", "Signature", "Expires"],
                [
                    [
                        c.get("subject"),
                        c.get("issuer"),
                        f"{c.get('public_key_algorithm')} {c.get('public_key_bits') or ''}",
                        c.get("signature_algorithm"),
                        fmt_ts(c.get("not_after")),
                    ]
                    for c in chain
                ],
                [24, 24, 14, 20, 18],
            ),
        ]
    ver = tls.get("verification") or {}
    if ver:
        out += [
            P("Certificate verification", "h2"),
            kv_table(
                [
                    ("Trusted", ver.get("trusted")),
                    ("Result", ver.get("message")),
                    ("Host name matches", ver.get("hostname_match")),
                ]
            ),
        ]
    probes = scan.get("probes") or []
    if probes:
        rows = []
        for p in probes:
            o = p.get("observation") or {}
            rows.append(
                [
                    p.get("label") or p.get("id"),
                    "ok" if o.get("ok") else (o.get("error_code") or "failed"),
                    o.get("tls_version"),
                    o.get("group"),
                    fmt_num(o.get("handshake_ms")),
                    fmt_num(o.get("bytes_sent")),
                    fmt_num(o.get("bytes_received")),
                ]
            )
        out += [
            P("Handshake probes", "h2"),
            data_table(
                ["Probe", "Result", "TLS", "Group", "ms", "Sent B", "Recv B"],
                rows,
                [26, 11, 10, 22, 8, 10, 10],
            ),
            P(
                "Handshake time and byte counts are measured from the real exchange with the target; they include "
                "network latency and vary between runs.",
                "small",
            ),
        ]
    http = scan.get("http") or {}
    if http:
        hsts = http.get("hsts") or {}
        out += [
            P("HTTP response", "h2"),
            kv_table(
                [
                    ("Status", http.get("status")),
                    ("Error", http.get("error")),
                    ("HSTS present", hsts.get("present")),
                    ("HSTS max-age", hsts.get("max_age")),
                    ("includeSubDomains", hsts.get("include_subdomains")),
                    ("preload", hsts.get("preload")),
                ]
            ),
        ]
    return out


def sec_findings_table(scan: dict) -> list[Flowable]:
    findings = _findings(scan)
    out: list[Flowable] = [P("Findings", "h1")]
    if not findings:
        return [*out, P("No findings were recorded for this assessment.")]
    rows = [
        [
            f.get("id"),
            f.get("title"),
            sev_chip(f.get("severity", "info")),
            f.get("category"),
            f.get("confidence"),
        ]
        for f in findings
    ]
    out.append(
        data_table(
            ["ID", "Finding", "Severity", "Category", "Confidence"],
            rows,
            [13, 45, 14, 17, 11],
            bold_first=True,
        )
    )
    return out


def sec_evidence(scan: dict) -> list[Flowable]:
    out: list[Flowable] = [P("Supporting evidence", "h1")]
    findings = _findings(scan)
    if not findings:
        return [*out, P("No findings, therefore no evidence items to list.")]
    for f in findings:
        out.append(P(f"{f.get('id')}  {f.get('title')}", "h3"))
        if f.get("description"):
            out.append(P(f["description"]))
        ev = f.get("evidence") or []
        if ev:
            out.append(
                data_table(["Observation", "Value"], [[e.get("label"), e.get("value")] for e in ev], [30, 70])
            )
        refs = f.get("references") or []
        if refs:
            out.append(
                P("References: " + "; ".join(f"{r.get('label')} ({r.get('url')})" for r in refs), "small")
            )
    return out


def sec_risk(scan: dict) -> list[Flowable]:
    out: list[Flowable] = [P("Risk and business implications", "h1")]
    findings = [f for f in _findings(scan) if f.get("business_impact")]
    if not findings:
        return [*out, P("No business-impact statements were recorded.")]
    out.append(
        data_table(
            ["Finding", "Severity", "Implication"],
            [
                [
                    f"{f.get('id')} {f.get('title')}",
                    sev_chip(f.get("severity", "info")),
                    f.get("business_impact"),
                ]
                for f in findings
            ],
            [30, 13, 57],
        )
    )
    return out


def sec_remediation(scan: dict) -> list[Flowable]:
    out: list[Flowable] = [P("Remediation recommendations", "h1")]
    findings = [f for f in _findings(scan) if f.get("remediation")]
    if not findings:
        return [*out, P("No remediation actions were recorded.")]
    out.append(
        data_table(
            ["Finding", "Recommended action"],
            [[f"{f.get('id')} {f.get('title')}", f.get("remediation")] for f in findings],
            [33, 67],
        )
    )
    return out


def sec_roadmap(roadmap: dict | None) -> list[Flowable]:
    out: list[Flowable] = [P("Migration roadmap", "h1")]
    stages = (roadmap or {}).get("stages") or []
    if not stages:
        return [*out, P("No migration roadmap is available for this scan.")]
    out.append(
        P(
            "Six stages take an organisation from discovery to validated post-quantum operation. "
            "Recommendations are derived from the findings of this assessment."
        )
    )
    for st in stages:
        out.append(P(f"Stage {st.get('id')}: {st.get('name')}", "h2"))
        if st.get("summary"):
            out.append(P(st["summary"]))
        recs = st.get("recommendations") or []
        if not recs:
            out.append(P("No actions are required at this stage based on the observations.", "small"))
            continue
        rows = []
        for rec in recs:
            detail = [f"<b>{esc(rec.get('title'))}</b>"]
            if rec.get("description"):
                detail.append(esc(rec["description"]))
            if rec.get("action"):
                detail.append(f"<b>Action:</b> {esc(rec['action'])}")
            if rec.get("technical_impact"):
                detail.append(f"<b>Impact:</b> {esc(rec['technical_impact'])}")
            if rec.get("compatibility"):
                detail.append(f"<b>Compatibility:</b> {esc(rec['compatibility'])}")
            if rec.get("verification"):
                detail.append(f"<b>Verify:</b> {esc(rec['verification'])}")
            if rec.get("dependencies"):
                detail.append(f"<b>Depends on:</b> {esc(', '.join(map(str, rec['dependencies'])))}")
            rows.append(
                [rec.get("id"), PM("<br/>".join(detail), "cell"), rec.get("priority"), rec.get("complexity")]
            )
        out.append(
            data_table(
                ["ID", "Recommendation", "Priority", "Complexity"], rows, [12, 66, 11, 11], bold_first=True
            )
        )
    return out


def sec_standards() -> list[Flowable]:
    out: list[Flowable] = [P("Relevant standards", "h1")]
    out += bullets([f"{label}: {url}" for label, url in STANDARDS])
    return out


def sec_limitations(scan: dict | None) -> list[Flowable]:
    out: list[Flowable] = [P("Assumptions and limitations", "h1")]
    items = list(BASE_LIMITATIONS)
    for lim in (scan or {}).get("limitations") or []:
        if lim not in items:
            items.append(lim)
    return [*out, *bullets(items)]


def sec_versions(scan: dict | None = None) -> list[Flowable]:
    return [
        P("Application and scanner version", "h1"),
        kv_table(
            [
                ("Application", f"{APP_NAME} {__version__}"),
                ("Scanner", (scan or {}).get("scanner_version") or SCANNER_VERSION),
                ("Report generated", now_utc()),
            ]
        ),
    ]


SCAN_KINDS: dict[str, dict[str, Any]] = {
    "readiness": {
        "title": "Quantum-Readiness Report",
        "sections": ["summary", "scope", "readiness", "findings", "limits", "versions"],
    },
    "tls": {
        "title": "TLS Assessment Report",
        "sections": ["summary", "scope", "tls", "findings", "evidence", "limits", "versions"],
    },
    "migration": {
        "title": "Migration Roadmap Report",
        "sections": [
            "summary",
            "scope",
            "readiness_short",
            "findings",
            "remediation",
            "roadmap",
            "standards",
            "limits",
            "versions",
        ],
    },
    "consolidated": {
        "title": "Consolidated Quantum-Readiness Report",
        "sections": [
            "summary",
            "scope",
            "readiness",
            "tls",
            "findings",
            "evidence",
            "risk",
            "remediation",
            "roadmap",
            "standards",
            "limits",
            "versions",
        ],
    },
}


def build_scan_report(kind: str, scan: dict, roadmap: dict | None = None, *, compress: bool = True) -> bytes:
    cfg = SCAN_KINDS[kind]
    builders: dict[str, Callable[[], list[Flowable]]] = {
        "summary": lambda: sec_summary(scan),
        "scope": lambda: sec_scope(scan),
        "readiness": lambda: sec_readiness(scan),
        "readiness_short": lambda: sec_readiness(scan, with_checks=False),
        "tls": lambda: sec_tls(scan),
        "findings": lambda: sec_findings_table(scan),
        "evidence": lambda: sec_evidence(scan),
        "risk": lambda: sec_risk(scan),
        "remediation": lambda: sec_remediation(scan),
        "roadmap": lambda: sec_roadmap(roadmap),
        "standards": sec_standards,
        "limits": lambda: sec_limitations(scan),
        "versions": lambda: sec_versions(scan),
    }
    story: list[Flowable] = []
    for name in cfg["sections"]:
        story += builders[name]()
    target = scan.get("target") or scan.get("host") or ""
    cover = {
        "title": cfg["title"],
        "subtitle": "TLS post-quantum readiness assessment",
        "details": [
            ("Target", target),
            ("Assessment ID", scan.get("id")),
            ("Assessed", fmt_ts(scan.get("finished_at") or scan.get("created_at"))),
            ("Report generated", now_utc()),
            (
                "Version",
                f"{APP_NAME} {__version__}, scanner {scan.get('scanner_version') or SCANNER_VERSION}",
            ),
        ],
        "note": "Custom engineering assessment of externally observable TLS configuration. Not a NIST compliance "
        "score; does not imply quantum security.",
    }
    return _build(
        f"{APP_NAME} {cfg['title']}",
        f"{cfg['title']}  |  {target}"[:90],
        f"{APP_NAME} {__version__}  |  {scan.get('id', '')}  |  {now_utc()}",
        cover,
        story,
        compress,
    )


# ----------------------------------------------------------------------------------------------
# Benchmark report
# ----------------------------------------------------------------------------------------------

OP_LABELS = {
    "keygen": "Key generation",
    "encapsulate": "Encapsulation",
    "decapsulate": "Decapsulation",
    "sign": "Signing",
    "verify": "Verification",
    "encrypt": "Encryption",
    "decrypt": "Decryption",
    "derive": "Shared secret derivation",
    "handshake": "TLS handshake",
}


def bar_chart(labels: Sequence[str], values: Sequence[float], unit: str) -> Drawing:
    width = CONTENT_W
    height = 22 + 15 * len(labels)
    d = Drawing(width, height)
    ch = HorizontalBarChart()
    ch.x, ch.y = 112, 12
    ch.width, ch.height = width - 112 - 56, height - 22
    ch.data = [list(values)]
    ch.categoryAxis.categoryNames = [esc_plain(label) for label in labels]
    ch.categoryAxis.reverseDirection = 1
    ch.categoryAxis.labels.fontName = "Helvetica"
    ch.categoryAxis.labels.fontSize = 7
    ch.categoryAxis.labels.boxAnchor = "e"
    ch.categoryAxis.visibleTicks = 0
    ch.valueAxis.valueMin = 0
    ch.valueAxis.valueMax = (max(values) if values else 1) * 1.15 or 1
    ch.valueAxis.labels.fontName = "Helvetica"
    ch.valueAxis.labels.fontSize = 6.5
    ch.valueAxis.visibleGrid = 1
    ch.valueAxis.gridStrokeColor = RULE
    ch.bars[0].fillColor = VIOLET
    ch.bars[0].strokeColor = None
    ch.barWidth = 8
    ch.barLabelFormat = lambda v: fmt_num(v)
    ch.barLabels.nudge = 4
    ch.barLabels.fontName = "Helvetica"
    ch.barLabels.fontSize = 6.5
    ch.barLabels.boxAnchor = "w"
    ch.barLabels.dx = 2
    d.add(ch)
    return d


def build_benchmark_report(b: dict, *, compress: bool = True) -> bytes:
    results = b.get("results") or []
    cfg = b.get("config") or {}
    env = b.get("environment") or {}
    story: list[Flowable] = [P("Summary", "h1")]
    cat = b.get("category")
    algos = ", ".join(b.get("algorithms") or [])
    story.append(
        P(
            f"This report presents measurements from a {cat} benchmark run on {algos}. Every figure comes from a "
            "real operation executed on the host described below; no value is simulated or estimated."
        )
    )
    story.append(
        kv_table(
            [
                ("Benchmark ID", b.get("id")),
                ("Status", b.get("status")),
                ("Category", cat),
                ("Iterations per operation", cfg.get("iterations")),
                ("Warm-up iterations", cfg.get("warmup")),
                ("Payload", f"{fmt_num(cfg['payload_bytes'])} bytes" if cfg.get("payload_bytes") else None),
                ("Started", fmt_ts(b.get("created_at"))),
                ("Finished", fmt_ts(b.get("finished_at"))),
                ("Measurements", len(results)),
            ]
        )
    )
    if b.get("error"):
        story.append(P(f"Run error: {b['error']}", "small"))

    story += [P("Scope and methodology", "h1")]
    story += bullets(
        [
            "Each operation is timed individually with a monotonic high-resolution clock (time.perf_counter_ns). Only the "
            "operation itself is inside the timed region; set-up such as nonce generation is excluded.",
            "Warm-up iterations run first and are discarded. Statistics are computed over the remaining samples: minimum, "
            "maximum, mean, median, sample standard deviation and the 95th percentile (linear interpolation between "
            "closest ranks).",
            "Slow parameter sets are given fewer iterations and the run has an overall time budget; any such limit is "
            "listed under Notes.",
            "Key, ciphertext and signature sizes are measured from the bytes actually produced and shown next to the "
            "reference sizes in the relevant NIST standard.",
            "Benchmarks on shared or virtualised hardware vary with system load; compare runs taken on the same machine.",
        ]
    )

    story += [
        P("Environment", "h1"),
        kv_table(
            [
                ("Platform", env.get("platform")),
                ("Machine", env.get("machine")),
                ("CPU", env.get("cpu")),
                ("CPU count", env.get("cpu_count")),
                ("Python", env.get("python")),
                (
                    "Providers",
                    "; ".join(
                        f"{p.get('name')} {p.get('version') or ''} ({'available' if p.get('available') else 'unavailable'})"
                        for p in env.get("providers") or []
                    ),
                ),
            ]
        ),
    ]

    story.append(P("Results", "h1"))
    if not results:
        story.append(P("No measurements were recorded."))
    ops: list[str] = []
    for r in results:
        if r["operation"] not in ops:
            ops.append(r["operation"])
    for op in ops:
        rows = [r for r in results if r["operation"] == op]
        block: list[Flowable] = [P(OP_LABELS.get(op, op), "h2")]
        has_thr = any(r.get("throughput_mib_s") for r in rows)
        headers = ["Algorithm", "Provider", "n", "Min", "Mean", "Median", "P95", "Std dev"] + (
            ["MiB/s"] if has_thr else []
        )
        body = []
        for r in rows:
            s = r["stats"]
            line = [
                r["algorithm"],
                r["provider"],
                s.get("n"),
                fmt_num(s.get("min")),
                fmt_num(s.get("mean")),
                fmt_num(s.get("median")),
                fmt_num(s.get("p95")),
                fmt_num(s.get("stdev")),
            ]
            if has_thr:
                line.append(fmt_num(r.get("throughput_mib_s")))
            body.append(line)
        widths = [24, 13, 6, 10, 10, 10, 10, 10] + ([9] if has_thr else [])
        block.append(data_table(headers, body, widths, bold_first=True))
        block.append(P("Times in milliseconds.", "small"))
        if has_thr:
            block.append(
                bar_chart(
                    [r["algorithm"] for r in rows], [r.get("throughput_mib_s") or 0 for r in rows], "MiB/s"
                )
            )
            block.append(P("Chart: throughput in MiB/s (higher is faster).", "small"))
        else:
            block.append(
                bar_chart([r["algorithm"] for r in rows], [r["stats"].get("median") or 0 for r in rows], "ms")
            )
            block.append(P("Chart: median time in milliseconds (lower is faster).", "small"))
        story.append(KeepTogether(block[:2]))
        story += block[2:]

    sizes = b.get("sizes") or []
    refs = {r["algorithm"]: r for r in b.get("reference_sizes") or []}
    if sizes:
        story.append(P("Sizes: measured and reference", "h1"))
        rows = []
        for s in sizes:
            ref = refs.get(s["algorithm"], {})

            def pair(key: str, s: dict = s, ref: dict = ref) -> str:
                m = s.get(key)
                if m is None:
                    return "—"
                r = ref.get(key)
                return f"{fmt_num(m)} / {fmt_num(r)}" if r is not None else fmt_num(m)

            rows.append(
                [
                    s["algorithm"],
                    pair("public_key"),
                    pair("private_key"),
                    pair("ciphertext"),
                    pair("signature"),
                    fmt_num(s.get("shared_secret")),
                ]
            )
        story.append(
            data_table(
                ["Algorithm", "Public key", "Private key", "Ciphertext", "Signature", "Shared secret"],
                rows,
                [24, 15, 17, 15, 15, 14],
                bold_first=True,
            )
        )
        story.append(
            P(
                "Cells show measured bytes / reference bytes from the standard. Reference source: "
                + ", ".join(sorted({r.get("source") for r in refs.values() if r.get("source")}) or ["n/a"])
                + ". Private key sizes measured here are PKCS#8 exports and can differ from the expanded key "
                "size in the standard.",
                "small",
            )
        )
        encs = sorted(
            {
                f"{s['algorithm']}: public key {s.get('public_key_encoding')}, private key "
                f"{s.get('private_key_encoding')}"
                for s in sizes
                if s.get("public_key_encoding")
            }
        )
        story += bullets(encs)

    tls_sum = b.get("tls_summary") or []
    if tls_sum:
        story.append(P("TLS handshake sizes", "h1"))
        story.append(
            data_table(
                ["Profile", "Negotiated group", "Median bytes sent", "Median bytes received", "OK", "Failed"],
                [
                    [
                        t.get("algorithm"),
                        t.get("group"),
                        fmt_num(t.get("bytes_sent")),
                        fmt_num(t.get("bytes_received")),
                        t.get("ok_handshakes"),
                        t.get("failed_handshakes"),
                    ]
                    for t in tls_sum
                ],
                [16, 26, 18, 20, 8, 8],
                bold_first=True,
            )
        )

    story.append(P("Notes", "h1"))
    story += bullets(b.get("notes") or [])
    story.append(P("Assumptions and limitations", "h1"))
    story += bullets(
        [
            "Results describe this host, this software stack and this moment. They are not a statement about other "
            "hardware or implementations.",
            "The timed code is Python calling native libraries; it includes call overhead of the binding layer.",
            "Native memory use is not reported because it cannot be measured reliably from Python.",
        ]
    )
    story += sec_versions()
    cover = {
        "title": "Benchmark Report",
        "subtitle": f"{cat} benchmark, {len(results)} measurements",
        "details": [
            ("Benchmark ID", b.get("id")),
            ("Algorithms", algos),
            ("Run started", fmt_ts(b.get("created_at"))),
            ("Report generated", now_utc()),
            ("Version", f"{APP_NAME} {__version__}"),
        ],
        "note": "All figures are measured from real operations on the host listed in this report.",
    }
    return _build(
        f"{APP_NAME} Benchmark Report",
        f"Benchmark Report  |  {cat}",
        f"{APP_NAME} {__version__}  |  {b.get('id', '')}  |  {now_utc()}",
        cover,
        story,
        compress,
    )


# ----------------------------------------------------------------------------------------------
# Signature verification report
# ----------------------------------------------------------------------------------------------


def build_signature_report(v: dict, *, compress: bool = True) -> bytes:
    valid = bool(v.get("valid"))
    story: list[Flowable] = [P("Verification result", "h1")]
    story.append(
        chip(
            "Valid" if valid else "Invalid", SEVERITY_COLORS["low"] if valid else SEVERITY_COLORS["critical"]
        )
    )
    story.append(Spacer(1, 6))
    if valid:
        story.append(P("The signature is mathematically valid for the stated message and public key."))
    else:
        story.append(
            P(
                "The signature did not verify for the stated message and public key."
                + (f" Reason: {v['reason']}" if v.get("reason") else "")
            )
        )
    timing = v.get("timing_ms") or {}
    story.append(Spacer(1, 4))
    story.append(
        kv_table(
            [
                ("File name (label you supplied)", v.get("file_name")),
                ("Signature algorithm", v.get("signature_algorithm") or v.get("algorithm")),
                ("Message SHA-256", v.get("message_sha256")),
                ("Public key fingerprint (SHA-256)", v.get("public_key_fingerprint")),
                (
                    "Verification time",
                    f"{fmt_num(timing.get('verify'))} ms" if timing.get("verify") is not None else None,
                ),
                ("Verified at", v.get("verified_at") or now_utc()),
            ]
        )
    )
    story.append(P("Scope and interpretation", "h1"))
    story += bullets(
        [
            "Verification checks that the signature was produced by the private key matching the given public key over "
            "exactly this message. It does not establish who holds that key; confirm the fingerprint through a trusted "
            "channel.",
            "The report records a hash of the message and a fingerprint of the public key. The message, the signature "
            "and any private key are not included.",
            "A valid result says nothing about the contents of the file being safe or authorised.",
        ]
    )
    story += sec_versions()
    cover = {
        "title": "Signature Verification Report",
        "subtitle": "Digital signature check",
        "details": [
            ("File", v.get("file_name") or "not specified"),
            ("Algorithm", v.get("signature_algorithm") or v.get("algorithm")),
            ("Result", "VALID" if valid else "INVALID"),
            ("Report generated", now_utc()),
            ("Version", f"{APP_NAME} {__version__}"),
        ],
        "note": "Verification confirms key and message consistency only; it does not identify the signer.",
    }
    return _build(
        f"{APP_NAME} Signature Verification Report",
        "Signature Verification Report",
        f"{APP_NAME} {__version__}  |  {now_utc()}",
        cover,
        story,
        compress,
    )
