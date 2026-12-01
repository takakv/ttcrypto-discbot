import io
import os
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from dotenv import load_dotenv
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_RIGHT
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer

load_dotenv()
COURSE = os.environ["CONSENT_COURSE"]
VERSION_DATE = os.environ["CONSENT_DATE"]
TEST_CONTACT = os.environ["CONSENT_CONTACT"]
DPO_CONTACT = os.environ["CONSENT_DPO"]

FONT_DIR = Path(__file__).resolve().parent.parent / "assets" / "fonts"

STATUTE_URL = ("https://www.riigikogu.ee/tegevus/dokumendiregister/dokument/"
               "b8e4b72f-031f-494b-b1e5-dc404f388770/")


def _register_fonts() -> None:
    if "Serif" in pdfmetrics.getRegisteredFontNames():
        return

    for name, file in [("Serif", "LiberationSerif-Regular.ttf"),
                       ("Serif-Bold", "LiberationSerif-Bold.ttf"),
                       ("Serif-Italic", "LiberationSerif-Italic.ttf"),
                       ("Sans", "LiberationSans-Regular.ttf"),
                       ("Sans-Bold", "LiberationSans-Bold.ttf")]:
        pdfmetrics.registerFont(TTFont(name, FONT_DIR / file))

    pdfmetrics.registerFontFamily("Serif", normal="Serif", bold="Serif-Bold",
                                  italic="Serif-Italic", boldItalic="Serif-Bold")


_BODY = ParagraphStyle("body", fontName="Serif", fontSize=12, leading=15,
                       alignment=TA_JUSTIFY, spaceAfter=8)
_STYLES = {
    "header": ParagraphStyle("header", fontName="Sans", fontSize=11, leading=13,
                             alignment=TA_RIGHT, spaceAfter=30),
    "title": ParagraphStyle("title", fontName="Sans-Bold", fontSize=14, leading=19,
                            alignment=TA_CENTER, spaceAfter=20),
    "heading": ParagraphStyle("heading", fontName="Serif-Bold", fontSize=12, leading=15,
                              spaceBefore=12, spaceAfter=2, keepWithNext=True),
    "body": _BODY,
    "bullet": ParagraphStyle("bullet", parent=_BODY, leftIndent=16, bulletIndent=0,
                             bulletFontName="Serif", spaceAfter=3),
    "bullet_last": ParagraphStyle("bullet_last", parent=_BODY, leftIndent=16,
                                  bulletIndent=0, bulletFontName="Serif"),
    "field": ParagraphStyle("field", parent=_BODY, alignment=0, spaceAfter=10),
    "footnote": ParagraphStyle("footnote", fontName="Serif", fontSize=9, leading=11,
                               spaceBefore=16),
}


def _story(name: str, id_code: str) -> list[Flowable]:
    s = _STYLES

    def p(text: str, style: str = "body") -> Paragraph:
        return Paragraph(text, s[style])

    def bullets(*items: str) -> list[Paragraph]:
        styles = [s["bullet"]] * (len(items) - 1) + [s["bullet_last"]]
        return [Paragraph(item, style, bulletText="•") for item, style in zip(items, styles)]

    return [
        p(f"{VERSION_DATE}<br/>Information System Authority", "header"),
        p("Request for Consent for Testing the Election Information System<br/>"
          f"and the I-voting System with {COURSE} Students", "title"),

        p("Statement of Consent", "heading"),
        p("By digitally signing this document, I consent to the processing of my "
          "personal data for the purpose described below in order to carry out RIA's "
          f"testing of the VIS and i-voting with {COURSE} students."),
        p(f"<b>Name:</b> {escape(name)}", "field"),
        p(f"<b>Personal identification code:</b> {escape(id_code)}", "field"),

        p("DATA PROTECTION TERMS", "heading"),

        p("1. Controller and contact", "heading"),
        p("The controller is the Information System Authority (RIA)."),
        p(f"Contact for the test (all requests concerning the testing and this consent): "
          f"{escape(TEST_CONTACT)}"),
        p(f"Data Protection Officer (DPO): {escape(DPO_CONTACT)}"),

        p("2. Purpose of processing", "heading"),
        p(f"RIA is carrying out testing with students of the TalTech course {COURSE}, with "
          "the aim of running through the election process in a test environment, including:"),
        *bullets("use of the voter list in the VIS (election information system),",
                 "conducting the voting,",
                 "checking technical reliability and the user flow (incl. logs, error "
                 "messages, load and functional tests)."),
        p("The test takes place only in the test environment and does not affect real "
          "elections. However, your real data, not anonymised data, is used for the testing."),

        p("3. What personal data is processed?", "heading"),
        p("To participate in the test and to compile the test voter list, the following "
          "data may be processed:"),
        *bullets("First name and surname",
                 "Personal identification code",
                 "Technical log data in the test environment (e.g. event timestamps, "
                 "session ID, application version, error messages, system logs)"),
        p("RIA confirms that only the data strictly necessary for carrying out the testing "
          "is processed."),

        p("4. Source of personal data", "heading"),
        p(f"I provide the data myself (via the {COURSE} course Discord bot)."),

        p("5. Legal basis", "heading"),
        p("The legal basis for processing the personal data is my consent (GDPR Article "
          "6(1)(a)) and point 4 of the Statute of the Election Information System."
          "<super>1</super>"),

        p("6. Voluntary participation and no consequences", "heading"),
        p("Participation is entirely voluntary."),
        p("Refusing to give consent or withdrawing it does not affect my assessment in "
          f"{COURSE} or any other aspect of my studies."),

        p("7. Withdrawal of consent", "heading"),
        p("I may withdraw my consent at any time by notifying the test contact given in "
          "point 1 of this form by e-mail."),
        p("Withdrawal:"),
        *bullets("stops further processing,",
                 "my record is removed from the test voter list at the earliest "
                 "opportunity and no later than after the end of the testing."),
        p("Withdrawal does not affect the lawfulness of processing carried out before "
          "the withdrawal."),

        p("8. Recipients of data and access", "heading"),
        p("Access is granted only to persons who need it to carry out the testing, and "
          "it is restricted on a role basis."),
        p("The data may be disclosed to employees of the State Electoral Office involved "
          "in this test and to the controllers of the information systems."),

        p("9. Retention period", "heading"),
        p("Test voter list and related administrative data: until the end of the testing."),
        p("Test logs: until the end of the testing, after which they are deleted or "
          "anonymised."),

        p("10. Rights of the data subject", "heading"),
        p("I have the right to request access to, rectification and erasure of my data, "
          "restriction of processing, and to receive information about the processing. "
          "Such requests are submitted to the test contact given in point 1, who forwards "
          "them to RIA."),

        Spacer(1, 6),
        p("<super>1</super> Statute of the Election Information System – Available at: "
          f'<link href="{STATUTE_URL}">{STATUTE_URL}</link>', "footnote"),
    ]


def build_agreement_pdf(name: str, id_code: str) -> bytes:
    _register_fonts()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=LETTER,
        leftMargin=inch, rightMargin=inch, topMargin=0.75 * inch, bottomMargin=0.75 * inch,
        title=f"Consent for testing the VIS and i-voting system with {COURSE} students",
        subject=f"Consent agreement for {name}",
    )
    doc.build(_story(name, id_code))
    return buf.getvalue()


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(f"usage: {sys.argv[0]} NAME ID_CODE [OUT.pdf]")
    out = Path(sys.argv[3] if len(sys.argv) == 4 else "agreement.pdf")
    out.write_bytes(build_agreement_pdf(sys.argv[1], sys.argv[2]))
    print(f"Wrote {out}")
