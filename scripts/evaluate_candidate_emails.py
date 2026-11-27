
"""Evaluate the selected candidate inside the email pipeline.

The production model and hybrid policy remain unchanged.
Candidate model loading is temporarily overridden in memory.
No URLs are visited.
"""

import hashlib
import io
import json
import math
import sys

from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import RandomForestClassifier


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine import analyze_eml
from app.engine.rules import default_config
from app.engine import url_classifier

from app.engine.url_features import (
    FEATURE_NAMES,
    FEATURE_VERSION
)

from evaluate import load_samples
from evaluate_hybrid import summarize


OUTPUT = ROOT / "reports" / "ml" / "robust"

CANDIDATES = ROOT / "models" / "candidates"

CANDIDATE_NAME = "hannousse_random_forest"


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def load_candidate():

    selection = json.loads(
        (
            OUTPUT / "validation_results.json"
        ).read_text(encoding="utf-8")
    )

    if (
        selection["selected_candidate"]
        != CANDIDATE_NAME
    ):
        raise ValueError(
            "Unexpected validation-selected candidate"
        )

    metadata = json.loads(
        (
            CANDIDATES
            / f"{CANDIDATE_NAME}_metadata.json"
        ).read_text(encoding="utf-8")
    )

    if metadata["model_name"] != CANDIDATE_NAME:
        raise ValueError("Model name mismatch")

    if (
        metadata["artifact"]
        != f"{CANDIDATE_NAME}.joblib"
    ):
        raise ValueError("Artifact filename mismatch")

    if metadata["feature_version"] != FEATURE_VERSION:
        raise ValueError("Feature version mismatch")

    if tuple(metadata["feature_names"]) != FEATURE_NAMES:
        raise ValueError("Feature order mismatch")

    if metadata["sklearn_version"] != sklearn.__version__:
        raise ValueError("Scikit-learn version mismatch")

    if metadata["positive_class"] != 1:
        raise ValueError("Positive class mismatch")

    feature_hash = sha256_file(
        ROOT / "app" / "engine" / "url_features.py"
    )

    if (
        feature_hash
        != metadata["feature_source_sha256"]
    ):
        raise ValueError(
            "Feature extractor integrity mismatch"
        )

    source_hash = sha256_file(
        ROOT / "dataset" / "Hannousse.csv"
    )

    if source_hash != metadata["source_dataset_sha256"]:
        raise ValueError("Source dataset mismatch")

    manifest_hash = sha256_file(
        OUTPUT / "split_manifest.csv"
    )

    if (
        manifest_hash
        != metadata["split_manifest_sha256"]
    ):
        raise ValueError("Split manifest mismatch")

    threshold = float(metadata["threshold"])

    if (
        not math.isfinite(threshold)
        or not 0 < threshold < 1
    ):
        raise ValueError("Invalid threshold")

    if not math.isclose(
        threshold,
        float(selection["thresholds"][CANDIDATE_NAME]),
        rel_tol=0,
        abs_tol=1e-12
    ):
        raise ValueError(
            "Validation threshold mismatch"
        )

    artifact = (
        CANDIDATES / f"{CANDIDATE_NAME}.joblib"
    ).read_bytes()

    digest = hashlib.sha256(
        artifact
    ).hexdigest()

    if digest != metadata["model_sha256"]:
        raise ValueError(
            "Candidate artifact integrity verification failed"
        )

    # Load only the trusted artifact produced locally
    # by train_robust_models.py.
    model = joblib.load(
        io.BytesIO(artifact)
    )

    if not isinstance(
        model, RandomForestClassifier
    ):
        raise ValueError(
            "Unexpected classifier type"
        )

    if list(model.classes_) != [0, 1]:
        raise ValueError("Class order mismatch")

    if model.n_features_in_ != len(FEATURE_NAMES):
        raise ValueError(
            "Feature dimension mismatch"
        )

    model.set_params(n_jobs=1)

    metadata = dict(metadata)

    metadata["model_version"] = digest[:12]

    return model, metadata


def evaluate_model(model_name, loader, samples):

    config = default_config()

    rows = []

    with patch.object(
        url_classifier,
        "load_model",
        loader
    ):

        for path, label in samples:

            result = analyze_eml(
                path.read_bytes(),
                path.name,
                config,
                1,
                max_bytes=2 * 1024 * 1024,
                include_ml=True
            )

            ml = result["ml"]

            if ml["status"] == "unavailable":

                raise RuntimeError(
                    f"ML unavailable: {path.name}"
                )

            rules_prediction = int(
                result["verdict"] != "clean"
            )

            raw_prediction = None

            if ml["analyzed_urls"] > 0:

                raw_prediction = int(
                    ml["high_risk_urls"] > 0
                )

            # Counterfactual experiment only:
            # what would happen if all high raw
            # ML scores could escalate a clean email?
            #
            # No production verdict is changed.

            hypothetical_hybrid = int(
                rules_prediction == 1
                or raw_prediction == 1
            )

            explanation_errors = []

            for prediction in ml["predictions"]:

                explanation = prediction.get(
                    "explanation"
                )

                if explanation:

                    explanation_errors.append(
                        explanation["consistency_error"]
                    )

            row = {

                "model": model_name,

                "file": path.name,

                "label": int(
                    label == "phishing"
                ),

                "rule_verdict": result["verdict"],

                "rules_prediction": rules_prediction,

                "ml_status": ml["status"],

                "ml_prediction": raw_prediction,

                "max_ml_score": ml["max_risk_score"],

                "analyzed_urls": ml["analyzed_urls"],

                "high_risk_urls": ml["high_risk_urls"],

                "hypothetical_hybrid":
                    hypothetical_hybrid,

                "ml_only_warning": bool(
                    rules_prediction == 0
                    and raw_prediction == 1
                ),

                "explanations_generated":
                    ml["explanations_generated"],

                "max_explanation_error": (
                    max(explanation_errors)
                    if explanation_errors
                    else None
                ),

                "pipeline_latency_ms":
                    result["latency_ms"],

                "ml_latency_ms":
                    ml["latency_ms"]
            }

            rows.append(row)

            print(

                f"{model_name} | {path.name} | "

                f"rules={result['verdict']} | "

                f"ML={ml['status']} | "

                f"score={ml['max_risk_score']} | "

                f"warning={raw_prediction}",

                flush=True
            )

    return rows


def evaluate_metrics(rows):

    covered = [
        r for r in rows
        if r["ml_prediction"] is not None
    ]

    complete = [
        r for r in covered
        if r["ml_status"] == "ok"
    ]

    def metrics(subset, key):

        return summarize(
            [r["label"] for r in subset],
            [r[key] for r in subset]
        )

    errors = [

        r["max_explanation_error"]

        for r in rows

        if r["max_explanation_error"] is not None
    ]

    return {

        "rules_all_emails":
            metrics(rows, "rules_prediction"),

        "rules_on_ml_covered_emails":
            metrics(covered, "rules_prediction"),

        "raw_ml_covered":
            metrics(covered, "ml_prediction"),

        "raw_ml_complete_coverage":
            metrics(complete, "ml_prediction"),

        "hypothetical_unrestricted_hybrid":
            metrics(rows, "hypothetical_hybrid"),

        "total_emails": len(rows),

        "covered_emails": len(covered),

        "complete_coverage_emails": len(complete),

        "abstentions":
            len(rows) - len(covered),

        "analyzed_urls": sum(
            r["analyzed_urls"] for r in rows
        ),

        "new_true_positives": [

            r["file"] for r in rows

            if r["label"] == 1
            and r["ml_only_warning"]
        ],

        "new_false_positives": [

            r["file"] for r in rows

            if r["label"] == 0
            and r["ml_only_warning"]
        ],

        "explanations_generated": sum(

            r["explanations_generated"]
            for r in rows
        ),

        "maximum_explanation_error": (
            max(errors)
            if errors
            else None
        ),

        "pipeline_mean_ms": float(
            np.mean([
                r["pipeline_latency_ms"]
                for r in rows
            ])
        ),

        "pipeline_p95_ms": float(
            np.percentile([
                r["pipeline_latency_ms"]
                for r in rows
            ], 95)
        ),

        "ml_mean_ms": float(
            np.mean([
                r["ml_latency_ms"]
                for r in rows
            ])
        ),

        "ml_p95_ms": float(
            np.percentile([
                r["ml_latency_ms"]
                for r in rows
            ], 95)
        )
    }


def main():

    OUTPUT.mkdir(
        parents=True,
        exist_ok=True
    )

    samples = list(load_samples())

    if not samples:
        raise RuntimeError("No labelled email samples")

    original_model, original_meta = (
        url_classifier.load_original_model()
    )

    candidate_model, candidate_meta = (
        load_candidate()
    )

    original_rows = evaluate_model(

        "original_random_forest",

        lambda: (
            original_model,
            original_meta
        ),

        samples
    )

    candidate_rows = evaluate_model(

        CANDIDATE_NAME,

        lambda: (
            candidate_model,
            candidate_meta
        ),

        samples
    )

    original_results = evaluate_metrics(
        original_rows
    )

    candidate_results = evaluate_metrics(
        candidate_rows
    )

    assert [

        (r["file"], r["label"], r["rules_prediction"])

        for r in original_rows

    ] == [

        (r["file"], r["label"], r["rules_prediction"])

        for r in candidate_rows
    ], "Inconsistent email comparison"

    comparison = []

    for name, results in [

        ("original_random_forest", original_results),

        (CANDIDATE_NAME, candidate_results)
    ]:

        for method in [

            "rules_all_emails",

            "raw_ml_covered",

            "raw_ml_complete_coverage",

            "hypothetical_unrestricted_hybrid"
        ]:

            comparison.append({

                "model": name,

                "method": method,

                **results[method]
            })

    frame = pd.DataFrame(comparison)

    print("\n" + "=" * 75)

    print("CANDIDATE EMAIL PIPELINE EVALUATION")

    print("=" * 75)

    print(
        frame.round(4).to_string(index=False)
    )

    print("\nCANDIDATE SUMMARY")

    print(json.dumps(

        candidate_results,

        indent=2,

        allow_nan=False
    ))

    pd.DataFrame(

        original_rows + candidate_rows

    ).to_csv(

        OUTPUT / "candidate_email_predictions.csv",

        index=False
    )

    frame.to_csv(

        OUTPUT / "candidate_email_comparison.csv",

        index=False
    )

    summary = {

        "dataset": "synthetic_email_corpus",

        "original_model_version":
            original_meta["model_version"],

        "candidate_model_version":
            candidate_meta["model_version"],

        "original_threshold":
            original_meta["threshold"],

        "candidate_threshold":
            candidate_meta["threshold"],

        "original_results":
            original_results,

        "candidate_results":
            candidate_results,

        "deployment_status":
            "Original deployment model unchanged",

        "limitations": [

            "The email corpus is synthetic.",

            "Email labels are not independent "
            "labels for individual URLs.",

            "Unrestricted hybrid escalation is "
            "evaluated as a counterfactual only.",

            "The existing structural scope is not "
            "used to evaluate raw candidate predictions.",

            "No threshold adjustment was performed."
        ]
    }

    (
        OUTPUT / "candidate_email_evaluation.json"
    ).write_text(

        json.dumps(
            summary,
            indent=2,
            allow_nan=False
        ),

        encoding="utf-8"
    )

    print("\n" + "=" * 75)

    print("EVALUATION COMPLETE")

    print("=" * 75)

    print("Original deployment model unchanged.")

    print("Candidate threshold unchanged.")

    print("Production hybrid policy unchanged.")

    print("No URLs were visited.")

    print("Reports saved to:", OUTPUT)


if __name__ == "__main__":

    main()
