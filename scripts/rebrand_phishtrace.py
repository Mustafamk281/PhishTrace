
"""Rebrand user-facing application components to PhishTrace.

Internal database names, session identifiers, environment
variables, evidence files and model artifacts are preserved.
"""

from pathlib import Path

import json
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent


REPLACEMENTS = {

    "app/config.py": [

        (
            'APP_NAME = "MailForensics"',
            'APP_NAME = "PhishTrace"'
        )
    ],

    "app/main.py": [

        (
            "MailForensics first run",
            "PhishTrace first run"
        ),

        (
            "mailforensics_case_",
            "phishtrace_case_"
        )
    ],

    "app/services.py": [

        (
            "MailForensics first-run accounts",
            "PhishTrace first-run accounts"
        )
    ],

    "static/index.html": [

        (
            "MailForensics",
            "PhishTrace"
        ),

        (
            'aria-hidden="true">MF</span>',
            'aria-hidden="true">PT</span>'
        )
    ],

    "static/app.js": [

        (
            "MailForensics",
            "PhishTrace"
        )
    ],

    "static/style.css": [

        (
            "MailForensics",
            "PhishTrace"
        )
    ],

    "run.py": [

        (
            "MailForensics",
            "PhishTrace"
        )
    ],

    "run_windows.bat": [

        (
            "MailForensics",
            "PhishTrace"
        )
    ],

    ".vscode/launch.json": [

        (
            "MailForensics",
            "PhishTrace"
        )
    ]
}


OPTIONAL_FILES = {

    ".vscode/launch.json",

    "run_windows.bat"
}


def prepare_updates():

    updates = {}

    originals = {}

    for relative_path, replacements in REPLACEMENTS.items():

        path = ROOT / relative_path

        if not path.is_file():

            if relative_path in OPTIONAL_FILES:

                print(
                    "Optional file unavailable:",
                    relative_path
                )

                continue

            raise FileNotFoundError(path)

        original = path.read_bytes()

        content = original.decode("utf-8-sig")

        updated = content

        for old, new in replacements:

            count = updated.count(old)

            if count == 0:

                if new in updated:

                    print(
                        "Already updated:",
                        relative_path,
                        new
                    )

                    continue

                raise RuntimeError(

                    f"Expected branding text missing "
                    f"in {relative_path}: {old!r}"
                )

            updated = updated.replace(
                old,
                new
            )

            print(

                f"Prepared {count} replacement(s): "
                f"{relative_path}"
            )

        if updated != content:

            originals[relative_path] = original

            updates[relative_path] = updated

    return originals, updates


def validate_internal_identifiers(updates):

    config = updates.get(

        "app/config.py",

        (
            ROOT / "app/config.py"
        ).read_text(encoding="utf-8-sig")
    )

    if '"mailforensics.db"' not in config:

        raise RuntimeError(
            "Database filename changed unexpectedly."
        )

    original_config = (

        ROOT / "app/config.py"

    ).read_text(encoding="utf-8-sig")

    original_env_lines = [

        line

        for line in original_config.splitlines()

        if "MF_" in line
    ]

    updated_env_lines = [

        line

        for line in config.splitlines()

        if "MF_" in line
    ]

    if original_env_lines != updated_env_lines:

        raise RuntimeError(
            "Environment configuration changed unexpectedly."
        )

    security = (

        ROOT / "app/security.py"

    ).read_text(encoding="utf-8-sig")

    if 'SESSION_COOKIE = "mf_session"' not in security:

        raise RuntimeError(
            "Unexpected session cookie configuration."
        )

    print("Internal compatibility checks passed.")


def validate_syntax(updates):

    for name, content in updates.items():

        if name.endswith(".py"):

            compile(
                content,
                name,
                "exec"
            )

        elif name.endswith(".json"):

            json.loads(content)

    node = shutil.which("node")

    if node and "static/app.js" in updates:

        with tempfile.TemporaryDirectory() as folder:

            temporary = (
                Path(folder) / "app.js"
            )

            temporary.write_text(

                updates["static/app.js"],

                encoding="utf-8"
            )

            subprocess.run(

                [
                    node,
                    "--check",
                    str(temporary)
                ],

                check=True
            )

    elif not node:

        print(
            "Node.js unavailable. "
            "Check JavaScript syntax manually."
        )

    print("Source validation completed.")


def apply_updates(originals, updates):

    backup = Path(

        tempfile.mkdtemp(

            prefix="PhishTrace_branding_backup_",

            dir=ROOT.parent
        )
    )

    for name, content in originals.items():

        destination = backup / name

        destination.parent.mkdir(

            parents=True,

            exist_ok=True
        )

        destination.write_bytes(content)

    written = []

    try:

        for name, content in updates.items():

            path = ROOT / name

            written.append(name)

            path.write_text(

                content,

                encoding="utf-8"
            )

            print("Updated:", name)

    except Exception:

        for name in reversed(written):

            (ROOT / name).write_bytes(
                originals[name]
            )

        raise

    print("\nBackup directory:", backup)


def main():

    print("=" * 65)

    print("PHISHTRACE BRANDING UPDATE")

    print("=" * 65)

    originals, updates = prepare_updates()

    validate_internal_identifiers(updates)

    validate_syntax(updates)

    if not updates:

        print("Application is already rebranded.")

        return

    apply_updates(
        originals,
        updates
    )

    print("\nBRANDING UPDATE COMPLETE")

    print("Application name: PhishTrace")

    print("Database filename preserved.")

    print("Session configuration preserved.")

    print("Environment variables preserved.")

    print("Existing evidence and model artifacts untouched.")


if __name__ == "__main__":

    main()
