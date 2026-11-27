
"""Apply guarded Phase 8 deployment updates."""

from pathlib import Path

import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent

updates = {}


def read(path):

    if path not in updates:

        updates[path] = (
            ROOT / path
        ).read_text(encoding="utf-8-sig")

    return updates[path]


def replace(path, old, new):

    content = read(path)

    count = content.count(old)

    if count != 1:

        raise RuntimeError(

            f"{path}: expected exactly one match, "

            f"found {count}.\n"

            f"Expected code:\n{old}\n\n"

            "No source files have been modified."
        )

    updates[path] = content.replace(
        old,
        new,
        1
    )


def update_classifier():

    path = "app/engine/url_classifier.py"

    replace(

        path,

        "from .ml_scope import SCOPE_VERSION, scope_reasons",

        """from .deployed_model import (
    ADVISORY_SCOPE_VERSION as SCOPE_VERSION,
    POLICY_VERSION,
    load_deployed_model as load_model,
    build_hybrid,
)"""
    )

    replace(

        path,

        'POLICY_VERSION = "2.0.0"',

        '# Deployment policy version is imported above.'
    )

    # Preserve the original model loader for experiments.

    replace(

        path,

        "def load_model():",

        "def load_original_model():"
    )

    # Candidate scores remain available, but no URL is
    # eligible for automatic escalation under V3.

    replace(

        path,

        """            reasons = scope_reasons(
                domain,
                features
            )""",

        """            reasons = ["advisory_only_policy"]"""
    )

    # Preserve Hybrid V2 for historical policy testing.

    replace(

        path,

        "def build_hybrid(rule_verdict, ml):",

        "def build_hybrid_v2(rule_verdict, ml):"
    )

    replace(

        path,

        '"policy_version": POLICY_VERSION,',

        '"policy_version": "2.0.0",'
    )


def update_frontend():

    path = "static/app.js"

    replacements = [

        (
            'hybrid.policy_version !== "2.0.0"',

            'hybrid.policy_version !== "3.0.0"'
        ),

        (
            "current applicability-aware assessment.",

            "current rule-led advisory assessment."
        ),

        (
            '"Applicable rule/ML disagreement"',

            '"Rule/ML signal difference"'
        ),

        (
            "Raw ML warning detected, but no high-risk prediction was eligible to influence the hybrid decision.",

            "Raw ML warning detected. Inspect the URL evidence. This warning does not automatically change the forensic verdict."
        ),

        (
            '"Maximum applicable ML score"',

            '"Maximum escalation-eligible ML score"'
        ),

        (
            '"URLs eligible for hybrid assessment"',

            '"URLs eligible for automatic escalation"'
        ),

        (
            '"URLs outside supported scope"',

            '"URLs excluded from automatic escalation"'
        ),

        (
            '"Eligible high-risk URLs"',

            '"Escalation-eligible high-risk URLs"'
        ),

        (
            "Predictions outside the supported structural scope are diagnostic only. They do not automatically change the forensic verdict.",

            "Under Hybrid V3, URL predictions are advisory evidence. The forensic rules determine the automatic email verdict."
        ),

        (
            "The model produced raw predictions but abstained from contributing to the email verdict.",

            "The model produced raw predictions, but none was eligible to automatically change the email verdict."
        ),

        (
            '"Within structural scope"',

            '"Eligible for automatic escalation"'
        ),

        (
            '"Outside structural scope"',

            '"Not eligible for automatic escalation"'
        ),

        (
            "This score is diagnostic only and does not automatically influence the hybrid verdict.",

            "This score is advisory evidence and does not automatically change the email verdict."
        ),

        (
            '"Scope limitations: "',

            '"Decision limitations: "'
        )
    ]

    # The maximum applicable score appears in both
    # the hybrid panel and ML investigation tab.

    content = read(path)

    old = '"Maximum applicable ML score"'

    if content.count(old) != 2:

        raise RuntimeError(

            f"{path}: expected two maximum applicable "

            "score labels. No files modified."
        )

    updates[path] = content.replace(

        old,

        '"Maximum escalation-eligible ML score"'
    )

    for old, new in replacements:

        if old == '"Maximum applicable ML score"':

            continue

        replace(
            path,
            old,
            new
        )


def update_report():

    path = "app/engine/report.py"

    replacements = [

        (
            'scope_label = "Within structural scope"',

            'scope_label = "Eligible for automatic escalation"'
        ),

        (
            'scope_label = "Outside structural scope"',

            'scope_label = "Not eligible for automatic escalation"'
        ),

        (
            "URLs eligible for hybrid assessment:",

            "URLs eligible for automatic escalation:"
        ),

        (
            "URLs outside model scope:",

            "URLs excluded from automatic escalation:"
        ),

        (
            "Eligible high-risk URLs:",

            "Escalation-eligible high-risk URLs:"
        ),

        (
            "Maximum applicable ML score:",

            "Maximum escalation-eligible ML score:"
        ),

        (
            "<b>Applicable rule/ML disagreement:</b>",

            "<b>Rule/ML signal difference:</b>"
        ),

        (
            """Predictions outside the model's supported scope are
diagnostic only and do not automatically alter the
forensic verdict.""",

            """Predictions not eligible for automatic escalation
are advisory only. The recorded policy determines
whether ML may change the forensic verdict."""
        )
    ]

    for old, new in replacements:

        replace(
            path,
            old,
            new
        )


def update_existing_tests():

    path = "tests/test_ml_integration.py"

    replace(

        path,

        'assert metadata["model_name"] == "random_forest"',

        'assert metadata["model_name"] == "hannousse_random_forest"'
    )

    # Keep the original model-corruption regression test.

    replace(

        path,

        "    import json\n",

        """    import json

    load_model = url_classifier.load_original_model
"""
    )

    # Historical policy tests still exercise Hybrid V2.

    replace(

        path,

        """    result = build_hybrid(
        rule,
        ml
    )""",

        """    result = url_classifier.build_hybrid_v2(
        rule,
        ml
    )"""
    )

    replace(

        path,

        'assert result["hybrid"]["policy_version"] == "2.0.0"',

        'assert result["hybrid"]["policy_version"] == "3.0.0"'
    )

    replace(

        path,

        """report["hybrid_assessment"]["policy_version"]
        == "2.0.0" """.rstrip(),

        """report["hybrid_assessment"]["policy_version"]
        == "3.0.0" """
        .rstrip()
    )

    path = "tests/test_ml_scope.py"

    replace(

        path,

        "    build_hybrid\n",

        "    build_hybrid_v2 as build_hybrid\n"
    )

    replace(

        path,

        """        "non_root_url"
        in prediction["scope_reasons"]""",

        """        "advisory_only_policy"
        in prediction["scope_reasons"]"""
    )


def update_experiments():

    # Preserve the original Random Forest as the baseline
    # if the historical experiments are run again.

    replace(

        "scripts/train_robust_models.py",

        "from app.engine.url_classifier import load_model",

        "from app.engine.url_classifier import load_original_model as load_model"
    )

    replace(

        "scripts/evaluate_candidate_emails.py",

        "url_classifier.load_model()",

        "url_classifier.load_original_model()"
    )

    path = "scripts/evaluate_hybrid.py"

    replacements = [

        (
            "one structurally eligible scored URL",

            "one URL eligible for automatic escalation"
        ),

        (
            '"Applicable ML email coverage:"',

            '"ML automatic-escalation email coverage:"'
        ),

        (
            '"Applicable ML URLs:"',

            '"Escalation-eligible ML URLs:"'
        ),

        (
            '"Outside-scope URLs:"',

            '"URLs excluded from automatic escalation:"'
        ),

        (
            '"Applicable ML warning emails:"',

            '"Escalation-eligible ML warning emails:"'
        ),

        (
            '"Disagreements:"',

            '"Rule/ML signal differences:"'
        )
    ]

    for old, new in replacements:

        replace(
            path,
            old,
            new
        )


def create_new_tests():

    path = "tests/test_ml_final_policy.py"

    if (ROOT / path).exists():

        raise RuntimeError(

            f"{path} already exists. "

            "No source files modified."
        )

    updates[path] = '''"""Regression tests for final ML deployment and Hybrid V3."""

import shutil

import pytest

from conftest import upload

from app.engine import deployed_model

from app.engine.url_classifier import (
    analyze_ml,
    build_hybrid,
    load_model
)


@pytest.mark.parametrize(
    "rule",
    ["clean", "suspicious", "phishing"]
)
@pytest.mark.parametrize("warning", [False, True])
def test_rule_verdict_preserved(rule, warning):

    ml = {
        "status": "ok",
        "analyzed_urls": 1,
        "high_risk_urls": int(warning),
        "eligible_urls": 0,
        "eligible_high_risk_urls": 0,
        "outside_scope_urls": 1
    }

    result = build_hybrid(rule, ml)

    assert result["policy_version"] == "3.0.0"

    assert result["verdict"] == rule

    assert result["raw_ml_warning"] == warning

    assert result["eligible_ml_warning"] is False

    assert result["review_required"] == (
        rule != "clean"
    )

    expected_difference = (
        (rule == "clean" and warning)
        or
        (rule != "clean" and not warning)
    )

    assert result["disagreement"] == expected_difference


@pytest.mark.parametrize(
    "status,review",
    [
        ("not_applicable", False),
        ("partial", True),
        ("unavailable", True)
    ]
)
def test_abstention_and_failure_handling(status, review):

    result = build_hybrid(
        "clean",
        {
            "status": status,
            "analyzed_urls": 0,
            "high_risk_urls": 0
        }
    )

    assert result["verdict"] == "clean"

    assert result["review_required"] == review

    assert result["raw_ml_warning"] is False

    assert result["disagreement"] is False


def test_candidate_deployment():

    model, metadata = load_model()

    assert model.n_features_in_ == 32

    assert list(model.classes_) == [0, 1]

    assert metadata["model_name"] == (
        "hannousse_random_forest"
    )

    assert metadata["threshold"] == pytest.approx(
        0.43004552194970375
    )

    result = analyze_ml(
        "https://example.org/account",
        ""
    )

    assert result["status"] == "ok"

    assert result["analyzed_urls"] == 1

    assert result["eligible_urls"] == 0

    assert result["outside_scope_urls"] == 1

    assert result["max_eligible_risk_score"] is None

    assert 0 <= result["max_risk_score"] <= 1

    prediction = result["predictions"][0]

    assert prediction["eligible_for_hybrid"] is False

    assert "advisory_only_policy" in (
        prediction["scope_reasons"]
    )

    assert prediction["explanation"] is not None

    assert (
        prediction["explanation"]["consistency_error"]
        <= 1e-6
    )


def test_candidate_artifact_corruption(
    tmp_path,
    monkeypatch
):

    name = deployed_model.MODEL_NAME

    metadata_name = f"{name}_metadata.json"

    shutil.copy2(
        deployed_model.CANDIDATE_DIR / metadata_name,
        tmp_path / metadata_name
    )

    (
        tmp_path / f"{name}.joblib"
    ).write_bytes(b"corrupted candidate")

    load_model.cache_clear()

    monkeypatch.setattr(
        deployed_model,
        "CANDIDATE_DIR",
        tmp_path
    )

    try:

        with pytest.raises(
            ValueError,
            match="integrity"
        ):

            load_model()

    finally:

        load_model.cache_clear()


def test_html_report_contains_final_policy(client_for):

    client = client_for("analyst")

    response = upload(
        client,
        "t1_phish_credential.eml"
    )

    assert response.status_code == 201

    case_id = response.json()["case_id"]

    report = client.get(
        f"/api/cases/{case_id}/report?format=html"
    )

    assert report.status_code == 200

    assert "hannousse_random_forest" in report.text

    assert "3.0.0" in report.text

    assert "advisory" in report.text.lower()

    assert (
        "Not eligible for automatic escalation"
        in report.text
    )
'''


def validate_syntax():

    deployed = (

        ROOT / "app" / "engine"
        / "deployed_model.py"
    )

    compile(

        deployed.read_text(encoding="utf-8-sig"),

        str(deployed),

        "exec"
    )

    for name, content in updates.items():

        if name.endswith(".py"):

            compile(
                content,
                name,
                "exec"
            )

    node = shutil.which("node")

    if node:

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

    else:

        print(
            "Node.js unavailable; JavaScript syntax "
            "must be checked manually."
        )


def write_updates():

    backup = Path(

        tempfile.mkdtemp(

            prefix="PhishTrace_phase8_backup_",

            dir=ROOT.parent
        )
    )

    written = []

    for name in updates:

        source = ROOT / name

        if source.exists():

            destination = backup / name

            destination.parent.mkdir(

                parents=True,

                exist_ok=True
            )

            shutil.copy2(

                source,

                destination
            )

    try:

        for name, content in updates.items():

            destination = ROOT / name

            written.append(name)

            destination.write_text(

                content,

                encoding="utf-8"
            )

            print("Updated:", name)

    except Exception:

        for name in reversed(written):

            original = backup / name

            destination = ROOT / name

            if original.exists():

                shutil.copy2(
                    original,
                    destination
                )

            elif destination.exists():

                destination.unlink()

        raise

    print("\nBackup directory:", backup)


def main():

    print("Checking existing source files...")

    update_classifier()

    update_frontend()

    update_report()

    update_existing_tests()

    update_experiments()

    create_new_tests()

    print("Checking Python and JavaScript syntax...")

    validate_syntax()

    print("All expected source blocks matched.")

    write_updates()

    print("\nPHASE 8 UPDATE COMPLETE")

    print("Candidate Random Forest activated.")

    print("Original model artifacts preserved.")

    print("Model thresholds unchanged.")

    print("Original feature extractor unchanged.")

    print("Hybrid V3 advisory policy installed.")

    print("Run the regression tests before using the application.")


if __name__ == "__main__":

    main()
