
"""
ARXPSI - Professional PDF Security Assessment Report
Phase 15: Advanced Reporting and Visualization

Maintains compatibility with the existing report manager.
Supports optional Phase 14 vulnerability intelligence data.
"""

from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)


# ==========================================
# REPORT COLORS
# ==========================================

NAVY = colors.HexColor("#12304A")
TEAL = colors.HexColor("#087E8B")
LIGHT_BLUE = colors.HexColor("#EAF2F8")
LIGHT_GREY = colors.HexColor("#F2F4F5")
DARK_GREY = colors.HexColor("#374151")
GREEN = colors.HexColor("#15803D")
RED = colors.HexColor("#B91C1C")
ORANGE = colors.HexColor("#C2410C")


# ==========================================
# PDF REPORT GENERATOR
# ==========================================

def generate_pdf_report(
    target,
    results,
    assessment,
    output_dir="reports",
    cve_findings=None,
    intelligence_data=None
):
    """
    Generate a professional ARXPSI security assessment PDF.

    Existing arguments remain compatible.

    Optional:
        cve_findings:
            List of CVE findings.

        intelligence_data:
            Combined Phase 14 intelligence report.
    """

    Path(output_dir).mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    filepath = (
        Path(output_dir) /
        f"arxpsi_security_assessment_{timestamp}.pdf"
    )

    document = SimpleDocTemplate(
        str(filepath),
        pagesize=landscape(A4),
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ARXPSITitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        textColor=NAVY,
        alignment=TA_CENTER,
        spaceAfter=8
    )

    subtitle_style = ParagraphStyle(
        "ARXPSISubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=DARK_GREY,
        alignment=TA_CENTER,
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "ARXPSIHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        textColor=NAVY,
        spaceBefore=12,
        spaceAfter=8
    )

    body_style = ParagraphStyle(
        "ARXPSIBody",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=DARK_GREY
    )

    small_style = ParagraphStyle(
        "ARXPSISmall",
        parent=body_style,
        fontSize=7,
        leading=9
    )

    story = []

    # ======================================
    # HELPER FUNCTIONS
    # ======================================

    def safe(value):
        """Escape text before adding it to a PDF paragraph."""

        if value is None:
            return ""

        return escape(str(value))

    def paragraph(value, style=body_style):
        return Paragraph(safe(value), style)

    def section(title):
        story.append(
            Paragraph(
                safe(title),
                heading_style
            )
        )

    def make_table(data, widths=None, font_size=7):
        """Create a consistently styled report table."""

        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                NAVY
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),
            (
                "FONTNAME",
                (0, 1),
                (-1, -1),
                "Helvetica"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                font_size
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.4,
                colors.grey
            ),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, LIGHT_GREY]
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            ),
            (
                "LEFTPADDING",
                (0, 0),
                (-1, -1),
                5
            ),
            (
                "RIGHTPADDING",
                (0, 0),
                (-1, -1),
                5
            ),
            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                5
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                5
            )
        ]))

        return table

    def get_intelligence_section(key, default=None):
        if not isinstance(intelligence_data, dict):
            return default

        return intelligence_data.get(key, default)

    # ======================================
    # EXTRACT PHASE 14 DATA
    # ======================================

    correlated_data = get_intelligence_section(
        "correlation",
        {}
    ) or {}

    prioritized_data = get_intelligence_section(
        "prioritization",
        {}
    ) or {}

    advisory_data = get_intelligence_section(
        "vendor_advisories",
        {}
    ) or {}

    evidence_data = get_intelligence_section(
        "evidence_verification",
        {}
    ) or {}

    if not isinstance(correlated_data, dict):
        correlated_data = {}

    if not isinstance(prioritized_data, dict):
        prioritized_data = {}

    if not isinstance(advisory_data, dict):
        advisory_data = {}

    if not isinstance(evidence_data, dict):
        evidence_data = {}

    findings = (
        prioritized_data.get("findings")
        or correlated_data.get("findings")
        or []
    )

    advisories = advisory_data.get("records", [])

    if not isinstance(findings, list):
        findings = []

    if not isinstance(advisories, list):
        advisories = []

    if cve_findings is None:
        cve_findings = findings

    if not isinstance(cve_findings, list):
        cve_findings = []

    # ======================================
    # COVER / REPORT HEADER
    # ======================================

    story.append(
        Paragraph(
            "ARXPSI SECURITY ASSESSMENT REPORT",
            title_style
        )
    )

    story.append(
        Paragraph(
            "A.K.S. Advanced Port Scanner | Version 5.0",
            subtitle_style
        )
    )

    story.append(
        Paragraph(
            "<b>CONFIDENTIAL - AUTHORIZED SECURITY ASSESSMENT</b>",
            ParagraphStyle(
                "Confidential",
                parent=body_style,
                alignment=TA_CENTER,
                textColor=RED
            )
        )
    )

    story.append(Spacer(1, 15))

    # ======================================
    # 1. EXECUTIVE SUMMARY
    # ======================================

    section("1. Executive Summary")

    executive_data = [
        ["Assessment Metric", "Result"],
        ["Target", safe(target)],
        ["Assessment Date", datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )],
        ["Total Ports Checked", str(len(results))],
        [
            "Open Ports",
            str(sum(
                1 for item in results
                if item.get("state") == "OPEN"
            ))
        ],
        [
            "Filtered Ports",
            str(sum(
                1 for item in results
                if item.get("state") == "FILTERED"
            ))
        ],
        [
            "Rule-Based Risk Score",
            f"{assessment.get('score', 0)}/100"
        ],
        [
            "Rule-Based Risk Level",
            safe(assessment.get("severity", "Unknown"))
        ],
        [
            "Intelligence Findings",
            str(len(findings))
        ]
    ]

    story.append(
        make_table(
            executive_data,
            [180, 440]
        )
    )

    story.append(Spacer(1, 10))

    story.append(
        paragraph(
            "This assessment summarizes the observed network "
            "services, rule-based security findings and available "
            "vulnerability intelligence. Results are preliminary "
            "and must be independently verified."
        )
    )

    # ======================================
    # 2. TARGET INFORMATION
    # ======================================

    section("2. Target Information")

    target_data = [
        ["Property", "Value"],
        ["Target Address", safe(target)],
        ["Scanner", "ARXPSI Advanced Port Scanner"],
        ["Scanner Version", "5.0"],
        ["Report Generated", datetime.now().isoformat(
            timespec="seconds"
        )]
    ]

    story.append(
        make_table(
            target_data,
            [180, 440]
        )
    )

    # ======================================
    # 3. PORT SCAN RESULTS
    # ======================================

    section("3. Port Scan and Service Inventory")

    scan_data = [[
        "Port",
        "Protocol",
        "State",
        "Service",
        "Version",
        "Category",
        "Confidence"
    ]]

    for item in results:

        scan_data.append([
            safe(item.get("port", "")),
            safe(item.get("protocol", "")),
            safe(item.get("state", "")),
            safe(item.get("service", "-")),
            safe(item.get("version", "-")),
            safe(item.get("category", "-")),
            safe(item.get("confidence", "-"))
        ])

    if len(scan_data) == 1:
        scan_data.append(["-", "-", "-", "-", "-", "-", "-"])

    story.append(
        make_table(
            scan_data,
            [45, 55, 65, 100, 90, 115, 90]
        )
    )

    # ======================================
    # 4. SECURITY RISK ASSESSMENT
    # ======================================

    section("4. Security Risk Assessment")

    risk_data = [
        ["Metric", "Result"],
        [
            "Risk Score",
            f"{assessment.get('score', 0)}/100"
        ],
        [
            "Risk Level",
            safe(assessment.get("severity", "Unknown"))
        ]
    ]

    story.append(
        make_table(
            risk_data,
            [180, 440]
        )
    )

    story.append(
        paragraph(
            "The risk score is a project-defined heuristic. "
            "It is not an official CVSS score and does not prove "
            "that a vulnerability exists."
        )
    )

    # ======================================
    # 5. SECURITY FINDINGS
    # ======================================

    section("5. Security Findings and Recommendations")

    security_findings = assessment.get("findings", [])

    if not security_findings:

        story.append(
            paragraph(
                "No predefined service risk rules were triggered."
            )
        )

    else:

        finding_data = [[
            "Port",
            "Service",
            "Points",
            "Finding",
            "Recommendation"
        ]]

        for finding in security_findings:

            finding_data.append([
                safe(finding.get("port")),
                safe(finding.get("service")),
                safe(finding.get("points")),
                Paragraph(
                    safe(finding.get("finding")),
                    small_style
                ),
                Paragraph(
                    safe(finding.get("recommendation")),
                    small_style
                )
            ])

        story.append(
            make_table(
                finding_data,
                [45, 80, 45, 210, 220]
            )
        )

    # ======================================
    # 6. SOFTWARE INVENTORY
    # ======================================

    section("6. Software Inventory")

    inventory = get_intelligence_section(
        "software_inventory",
        []
    ) or []

    if isinstance(inventory, dict):
        inventory = inventory.get("inventory", [])

    if not isinstance(inventory, list):
        inventory = []

    if inventory:

        inventory_table = [[
            "Port",
            "Service",
            "Product",
            "Version",
            "Confidence"
        ]]

        for item in inventory:

            inventory_table.append([
                safe(item.get("port")),
                safe(item.get("service")),
                safe(item.get("product")),
                safe(item.get("version")),
                safe(item.get("confidence"))
            ])

        story.append(
            make_table(
                inventory_table,
                [55, 105, 150, 110, 110]
            )
        )

    else:

        story.append(
            paragraph(
                "No software inventory records were supplied "
                "to the PDF generator."
            )
        )

    # ======================================
    # 7. CVE VULNERABILITY INTELLIGENCE
    # ======================================

    section("7. CVE Vulnerability Intelligence")

    if not cve_findings:

        story.append(
            paragraph(
                "No CVE findings were supplied. This does not "
                "establish that the target is free of vulnerabilities."
            )
        )

    else:

        cve_table = [[
            "CVE ID",
            "CVSS",
            "Severity",
            "Match Status",
            "Priority"
        ]]

        for finding in cve_findings:

            cve_table.append([
                safe(finding.get("cve_id", "Unknown")),
                safe(finding.get("cvss_score", "N/A")),
                safe(finding.get("severity", "Unknown")),
                safe(finding.get("match_status", "UNVERIFIED")),
                safe(finding.get("priority", "UNVERIFIED"))
            ])

        story.append(
            make_table(
                cve_table,
                [110, 65, 100, 170, 100]
            )
        )

        for finding in cve_findings:

            story.append(Spacer(1, 5))

            story.append(
                paragraph(
                    f"<b>{safe(finding.get('cve_id'))}</b>: "
                    f"{safe(finding.get('description', ''))}"
                )
            )

            url = finding.get("url", "")

            if url:
                story.append(
                    paragraph(
                        f"Reference: {url}",
                        small_style
                    )
                )

    # ======================================
    # 8. RISK PRIORITIZATION
    # ======================================

    section("8. Risk Prioritization")

    priority_counts = prioritized_data.get(
        "counts",
        {}
    )

    if isinstance(priority_counts, dict) and priority_counts:

        priority_table = [
            ["Priority", "Number of Findings"]
        ]

        for priority, count in priority_counts.items():

            priority_table.append([
                safe(priority),
                str(count)
            ])

        story.append(
            make_table(
                priority_table,
                [200, 200]
            )
        )

    else:

        story.append(
            paragraph(
                "No prioritized findings are available."
            )
        )

    story.append(
        paragraph(
            prioritized_data.get(
                "scoring_note",
                "Priority scores are project-defined estimates "
                "and must not be interpreted as official CVSS scores."
            )
        )
    )

    # ======================================
    # 9. VENDOR SECURITY ADVISORIES
    # ======================================

    section("9. Vendor Security Advisories")

    if not advisories:

        story.append(
            paragraph(
                "No vendor advisory records were supplied."
            )
        )

    else:

        advisory_table = [[
            "Product",
            "CVE ID",
            "Verification Status",
            "Vendor Advisory"
        ]]

        for advisory in advisories:

            advisory_table.append([
                safe(advisory.get("product")),
                safe(advisory.get("cve_id")),
                safe(advisory.get("verification_status")),
                Paragraph(
                    safe(advisory.get("vendor_advisory_url")),
                    small_style
                )
            ])

        story.append(
            make_table(
                advisory_table,
                [110, 100, 130, 270]
            )
        )

        story.append(
            paragraph(
                "Official source availability does not mean that "
                "an advisory has been manually verified."
            )
        )

    # ======================================
    # 10. EVIDENCE INTEGRITY
    # ======================================

    section("10. Evidence Integrity Verification")

    evidence_table = [
        ["Evidence Metric", "Result"],
        [
            "Total Records",
            str(evidence_data.get("total_records", 0))
        ],
        [
            "Valid Records",
            str(evidence_data.get("valid_records", 0))
        ],
        [
            "Invalid Records",
            str(evidence_data.get("invalid_records", 0))
        ]
    ]

    story.append(
        make_table(
            evidence_table,
            [180, 200]
        )
    )

    story.append(
        paragraph(
            "SHA-256 verification detects changes to the stored "
            "record content when compared with its stored hash. "
            "It does not provide a digital signature, prove "
            "authorship or establish a certified chain of custody."
        )
    )

    # ======================================
    # 11. REMEDIATION RECOMMENDATIONS
    # ======================================

    section("11. Remediation Recommendations")

    recommendations = [
        "Verify software product names and versions using "
        "reliable service banners and authorized host inspection.",

        "Check potential CVE matches against official vendor "
        "security advisories and affected-version information.",

        "Prioritize confirmed vulnerabilities using their "
        "severity, exposure and business impact.",

        "Disable unnecessary network services and restrict "
        "access to required ports.",

        "Maintain software updates and apply vendor-recommended "
        "security patches.",

        "Preserve investigation evidence and verify record "
        "integrity during subsequent analysis."
    ]

    for index, recommendation in enumerate(
        recommendations,
        start=1
    ):

        story.append(
            paragraph(
                f"{index}. {recommendation}"
            )
        )

        story.append(Spacer(1, 4))

    # ======================================
    # 12. DISCLAIMER
    # ======================================

    section("12. Assessment Disclaimer")

    story.append(
        paragraph(
            "This report is generated by ARXPSI for authorized "
            "network security assessment. Port states, service "
            "fingerprints, CVE candidates and project-defined "
            "risk priorities are preliminary observations. "
            "They do not independently establish exploitability "
            "or the presence of a confirmed vulnerability. "
            "Independent verification is required before "
            "making security decisions."
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "<i>Generated by ARXPSI - A.K.S. Advanced Port Scanner</i>",
            styles["Italic"]
        )
    )

    # ======================================
    # PAGE FOOTER
    # ======================================

    def add_page_footer(canvas, doc):

        canvas.saveState()

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(DARK_GREY)

        canvas.drawString(
            15 * mm,
            10 * mm,
            "ARXPSI | Authorized Security Assessment"
        )

        canvas.drawRightString(
            landscape(A4)[0] - 15 * mm,
            10 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # ======================================
    # BUILD PDF
    # ======================================

    document.build(
        story,
        onFirstPage=add_page_footer,
        onLaterPages=add_page_footer
    )

    return str(filepath)
