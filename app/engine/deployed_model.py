
"""Trusted deployment of the Hannousse Random Forest.

Hybrid V3 uses machine learning as advisory URL evidence.
The forensic rules remain responsible for the email verdict.
"""

from functools import lru_cache
from pathlib import Path

import hashlib
import io
import json
import math

import joblib
import sklearn

from sklearn.ensemble import RandomForestClassifier

from .url_features import FEATURE_NAMES, FEATURE_VERSION


ROOT = Path(__file__).resolve().parents[2]

CANDIDATE_DIR = ROOT / "models" / "candidates"

REPORT_DIR = ROOT / "reports" / "ml" / "robust"

MODEL_NAME = "hannousse_random_forest"

POLICY_VERSION = "3.0.0"

ADVISORY_SCOPE_VERSION = "advisory-only-v1"


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def read_json(path):

    return json.loads(
        path.read_text(encoding="utf-8")
    )


@lru_cache(maxsize=1)
def load_deployed_model():
    """Load the validated local candidate artifact."""

    metadata = read_json(

        CANDIDATE_DIR
        / f"{MODEL_NAME}_metadata.json"
    )

    selection = read_json(

        REPORT_DIR
        / "validation_results.json"
    )

    audit = read_json(

        REPORT_DIR
        / "dataset_audit.json"
    )

    if selection["selected_candidate"] != MODEL_NAME:

        raise ValueError(
            "Unexpected validation-selected model"
        )

    if metadata["model_name"] != MODEL_NAME:

        raise ValueError(
            "Deployment model name mismatch"
        )

    if metadata["artifact"] != f"{MODEL_NAME}.joblib":

        raise ValueError(
            "Unexpected deployment artifact"
        )

    if metadata["feature_version"] != FEATURE_VERSION:

        raise ValueError(
            "Feature version mismatch"
        )

    if tuple(metadata["feature_names"]) != FEATURE_NAMES:

        raise ValueError(
            "Feature order mismatch"
        )

    if metadata["sklearn_version"] != sklearn.__version__:

        raise ValueError(
            "Scikit-learn version mismatch"
        )

    if metadata["positive_class"] != 1:

        raise ValueError(
            "Positive class mismatch"
        )

    feature_hash = sha256_file(

        ROOT / "app" / "engine"
        / "url_features.py"
    )

    if feature_hash != metadata["feature_source_sha256"]:

        raise ValueError(
            "Feature extractor integrity mismatch"
        )

    if (

        metadata["source_dataset_sha256"]

        != audit["source_sha256"]

    ):

        raise ValueError(
            "Dataset provenance mismatch"
        )

    manifest_hash = sha256_file(

        REPORT_DIR
        / "split_manifest.csv"
    )

    if manifest_hash != metadata["split_manifest_sha256"]:

        raise ValueError(
            "Split manifest integrity mismatch"
        )

    threshold = float(
        metadata["threshold"]
    )

    if not math.isfinite(threshold) or not 0 < threshold < 1:

        raise ValueError(
            "Invalid deployment threshold"
        )

    selected_threshold = float(

        selection["thresholds"][MODEL_NAME]
    )

    if not math.isclose(

        threshold,

        selected_threshold,

        rel_tol=0,

        abs_tol=1e-12
    ):

        raise ValueError(
            "Validation threshold mismatch"
        )

    artifact = (

        CANDIDATE_DIR
        / f"{MODEL_NAME}.joblib"

    ).read_bytes()

    digest = hashlib.sha256(
        artifact
    ).hexdigest()

    if digest != metadata["model_sha256"]:

        raise ValueError(
            "Model integrity verification failed"
        )

    # Never load joblib artifacts submitted by application users.
    # Only locally trained and trusted files are permitted.

    model = joblib.load(
        io.BytesIO(artifact)
    )

    if not isinstance(
        model,
        RandomForestClassifier
    ):

        raise ValueError(
            "Unexpected classifier type"
        )

    if list(model.classes_) != [0, 1]:

        raise ValueError(
            "Class mapping mismatch"
        )

    if model.n_features_in_ != len(FEATURE_NAMES):

        raise ValueError(
            "Feature dimension mismatch"
        )

    model.set_params(n_jobs=1)

    metadata = dict(metadata)

    metadata["model_version"] = digest[:12]

    return model, metadata


def build_hybrid(rule_verdict, ml):
    """Rule-led verdict with independent ML advisory warnings."""

    status = ml["status"]

    analyzed = int(
        ml.get("analyzed_urls", 0)
    )

    raw_warning = (

        status in ("ok", "partial")

        and ml.get("high_risk_urls", 0) > 0
    )

    signal_difference = (

        rule_verdict == "clean"

        and raw_warning

    ) or (

        rule_verdict in ("suspicious", "phishing")

        and status == "ok"

        and analyzed > 0

        and not raw_warning
    )

    review_required = (

        rule_verdict != "clean"

        or status in ("partial", "unavailable")
    )

    if rule_verdict == "phishing":

        reason = (
            "Strong forensic findings are retained. "
            "ML cannot downgrade the rule verdict."
        )

    elif rule_verdict == "suspicious":

        reason = (
            "Existing forensic indicators require "
            "analyst review."
        )

    elif status == "unavailable":

        reason = (
            "ML is unavailable. Rules completed, but "
            "the ML assessment is incomplete. "
            "Manual review is required."
        )

    elif status == "partial":

        reason = (
            "URL analysis was incomplete. "
            "Manual review is required."
        )

    elif raw_warning:

        reason = (
            "No strong rule-based indicators were "
            "identified, but the URL classifier raised "
            "an advisory warning. Inspect the URL evidence "
            "before making an investigation decision."
        )

    elif status == "not_applicable":

        reason = (
            "No analyzable web URLs were available. "
            "Only forensic rules were applicable."
        )

    else:

        reason = (
            "Neither forensic rules nor the URL "
            "classifier identified a strong warning."
        )

    scope_note = None

    if analyzed > 0:

        scope_note = (
            "ML predictions are advisory only under "
            "Hybrid V3. They do not automatically change "
            "the email verdict or mandate manual review. "
            "URL scores are not calibrated email-level "
            "phishing probabilities."
        )

    return {

        "policy_version": POLICY_VERSION,

        "verdict": rule_verdict,

        "rule_verdict": rule_verdict,

        "ml_status": status,

        "disagreement": bool(signal_difference),

        "review_required": bool(review_required),

        "raw_ml_warning": bool(raw_warning),

        "eligible_ml_warning": False,

        "eligible_urls": 0,

        "outside_scope_urls": analyzed,

        "ml_scope_limited": analyzed > 0,

        "scope_note": scope_note,

        "reason": reason + (
            " No assessment guarantees email legitimacy."
        )
    }
