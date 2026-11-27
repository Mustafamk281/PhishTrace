"""Correct authentication claim descriptions without changing detection logic."""

from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parent.parent

SOURCE = ROOT / "app" / "engine" / "auth_results.py"

REPLACEMENTS = {

    (
        "We *parse* the verdicts that the receiving mail server already recorded; we do not perform\n"
        "live DNS lookups (out of scope: no external network access). Only the top-most\n"
        "Authentication-Results header is trusted, because it is added by the final receiving server;\n"
        "lower copies could have been injected by the sender and are reported as untrusted."
    ): (
        "We parse recorded authentication claims from uploaded email evidence.\n"
        "No live DNS lookups or cryptographic signature verification are performed.\n"
        "The top-most Authentication-Results header is selected for analysis,\n"
        "but its authenticity is not independently established.\n"
        "All recorded authentication headers may have been fabricated."
    ),

    "No receiving server recorded SPF/DKIM/DMARC results, so the sender cannot be verified.":

        "No supported authentication result headers were found. "
        "The sender's authenticity remains unverified.",

    "The sending server's IP is NOT authorised by the domain's SPF record.":

        "The recorded SPF result indicates a failure or permanent error. "
        "The result has not been independently verified.",

    "SPF returned '{results['spf']}': the domain does not vouch for this server.":

        "The recorded SPF result is '{results['spf']}'. "
        "This is an unverified authentication claim.",

    "The DKIM signature does not verify: the message was altered or the signature is forged.":

        "The recorded DKIM result indicates a failure or permanent error. "
        "This does not independently establish message alteration or signature forgery.",

    "The message was not DKIM-signed.":

        "No successful DKIM result is recorded and the selected result is none. "
        "The presence and validity of a DKIM signature have not been independently verified.",

    "DMARC failed: the visible From domain is not aligned with an authenticated SPF/DKIM domain.":

        "The recorded DMARC result indicates a failure or permanent error. "
        "Domain alignment has not been independently verified."
}


def main():

    original = SOURCE.read_text(encoding="utf-8-sig")

    updated = original

    for old, new in REPLACEMENTS.items():

        count = updated.count(old)

        if count != 1:

            raise RuntimeError(
                f"Expected exactly one source match; found {count}.\n"
                f"Source text: {old}\n"
                "No files modified."
            )

        updated = updated.replace(old, new, 1)

    compile(updated, str(SOURCE), "exec")

    backup = ROOT.parent / "PhishTrace_auth_results_backup.py"

    if backup.exists():

        raise RuntimeError(
            "Backup already exists. No files modified."
        )

    shutil.copy2(SOURCE, backup)

    SOURCE.write_text(
        updated,
        encoding="utf-8"
    )

    print("Authentication descriptions corrected.")
    print("Original file backed up:", backup)
    print("Rule IDs, scoring and detection logic unchanged.")


if __name__ == "__main__":

    main()