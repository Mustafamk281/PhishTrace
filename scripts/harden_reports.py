
"""Apply report-specific privacy reduction without altering stored evidence."""

from pathlib import Path

import shutil


ROOT = Path(__file__).resolve().parent.parent

SOURCE = ROOT / "app" / "engine" / "report.py"

BACKUP = ROOT.parent / "PhishTrace_report_phase11_backup.py"


REPLACEMENTS = [

    (
        """Email addresses are masked in selected fields.
Flagged URLs are defanged. Raw message bodies and evidence
files are not included. Reports retain evidence and report
SHA-256 checksums.""",

        """Reports apply best-effort privacy reduction.
Flagged web URLs are exported as defanged hosts only.
Recognizable secrets are redacted from exported text.
Raw evidence remains unchanged. Reports are not anonymous."""
    ),

    (
        "from ..redact import defang_url, mask_email",

        """from ..redact import (
    mask_email,
    report_url,
    redact_report_text,
    REPORT_PRIVACY_VERSION
)"""
    ),

    (
        "def report_digest(report: dict) -> str:",

        '''def _privacy_clean(value, key=None):
    """Create a privacy-reduced copy of report values."""

    # Preserve structured integrity identifiers exactly.
    # Free-form text is not covered by this exemption.

    preserved_hex_fields = {
        "sha256": 64,
        "md5": 32,
        "evidence_sha256": 64,
        "model_sha256": 64,
        "url_sha256": 64,
        "message_id_hash": 64,
        "message_id_sha256": 64,
        "case_id": 32,
        "analysis_id": 32,
        "model_version": 12
    }

    if isinstance(value, str):

        length = preserved_hex_fields.get(key)

        if (
            length is not None
            and len(value) == length
            and all(c in "0123456789abcdefABCDEF" for c in value)
        ):

            return value

        return redact_report_text(value)

    if isinstance(value, list):

        return [
            _privacy_clean(item)
            for item in value
        ]

    if isinstance(value, dict):

        return {
            k: _privacy_clean(v, k)
            for k, v in value.items()
        }

    return value


def report_digest(report: dict) -> str:'''
    ),

    (
        '"defanged_url": defang_url(l["href"]),',

        '"defanged_url": report_url(l["href"]),'
    ),

    (
        '"sanitised": True,',

        '''"sanitised": False,

        "privacy": {

            "version": REPORT_PRIVACY_VERSION,

            "mode": "best_effort_partial_redaction",

            "fully_anonymized": False,

            "notice": (
                "This report applies best-effort privacy reduction. "
                "It is not anonymous and may retain sensitive "
                "information in subjects, display names, domains, "
                "filenames, headers or free-form text. "
                "Review before external disclosure."
            ),

            "url_policy": (
                "Structured web URLs retain only defanged "
                "scheme and host. User information, ports, "
                "paths, queries and fragments are omitted."
            ),

            "text_policy": (
                "Recognizable secrets, web URLs, identification "
                "numbers and email addresses are redacted."
            ),

            "raw_evidence_modified": False
        },'''
    ),

    (
        '''    report["authentication"]["trust_status"] = (
        r["stages"]["authentication"].get(
            "trust_status",
            "unverified"
        )
    )''',

        '''    report["authentication"]["trust_status"] = "unverified"'''
    ),

    (
        """    # All fields must be finalized before hashing.
    report["report_sha256"] = report_digest(report)""",

        """    # Produce a separate privacy-reduced copy.
    # Do not modify the stored analysis or evidence.

    report = _privacy_clean(report)

    # Calculate integrity checksum after privacy reduction.
    report["report_sha256"] = report_digest(report)"""
    ),

    (
        "(sanitised)</h1>",

        """(privacy-reduced)</h1>

<p class=muted>
{e(report.get('privacy', {}).get('notice', 'Privacy reduction is not guaranteed.'))}
</p>"""
    ),

    (
        "Flagged links (FR-4, defanged)",

        "Flagged links (FR-4, defanged hosts only)"
    )
]


def main():

    original = SOURCE.read_text(
        encoding="utf-8-sig"
    )

    updated = original

    for old, new in REPLACEMENTS:

        count = updated.count(old)

        if count != 1:

            raise RuntimeError(

                f"Expected exactly one match; found {count}.\\n"

                f"Expected source text:\\n{old}\\n\\n"

                "No files have been modified."
            )

        updated = updated.replace(
            old,
            new,
            1
        )

    # Normalize actual encoding artifacts if present.
    # PowerShell may also display valid UTF-8 incorrectly.

    encoding_fixes = {

        "â€”": "-",
        "â‰¥": ">=",
        "Â·": "|"
    }

    for old, new in encoding_fixes.items():

        updated = updated.replace(
            old,
            new
        )

    compile(
        updated,
        str(SOURCE),
        "exec"
    )

    if BACKUP.exists():

        raise RuntimeError(

            "Backup already exists. "

            "No files modified."
        )

    shutil.copy2(
        SOURCE,
        BACKUP
    )

    SOURCE.write_text(
        updated,
        encoding="utf-8"
    )

    print("Report privacy hardening completed.")

    print("Backup:", BACKUP)

    print("Evidence and model hashes preserved.")

    print("Report checksums calculated after redaction.")

    print("Original HTML and ML sections retained.")

    print("Stored evidence and analysis unchanged.")


if __name__ == "__main__":

    main()
