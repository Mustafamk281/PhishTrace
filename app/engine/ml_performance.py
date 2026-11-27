
"""Read-only aggregate ML evaluation results."""

import json
import logging
import math

from pathlib import Path

from .url_classifier import load_model, POLICY_VERSION


ROOT = Path(__file__).resolve().parents[2]

REPORT_DIR = ROOT / "reports" / "ml"

LOGGER = logging.getLogger(__name__)


METRIC_KEYS = (
    "samples",
    "accuracy",
    "precision",
    "recall",
    "f1",
    "roc_auc",
    "average_precision",
    "false_positive_rate",
    "false_negative_rate",
    "tp",
    "tn",
    "fp",
    "fn"
)


def read_report(path, warnings):

    try:

        data = json.loads(
            path.read_text(encoding="utf-8")
        )

        if not isinstance(data, dict):

            raise ValueError("Invalid report structure")

        return data

    except (OSError, ValueError):

        warnings.append(
            f"Evaluation report unavailable: {path.name}"
        )

        return {}


def select_metrics(data):

    if not isinstance(data, dict):

        return {}

    output = {}

    for key in METRIC_KEYS:

        value = data.get(key)

        if value is None:

            output[key] = None

        elif (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
        ):

            output[key] = value

    return output


def get_performance():

    warnings = []

    active = {

        "status": "unavailable",

        "policy_version": POLICY_VERSION,

        "decision_mode": "advisory_only"
    }

    try:

        model, metadata = load_model()

        active.update({

            "status": "available",

            "model_name": metadata["model_name"],

            "model_version": metadata["model_version"],

            "model_sha256": metadata["model_sha256"],

            "threshold": float(metadata["threshold"]),

            "feature_count": int(model.n_features_in_),

            "tree_count": len(model.estimators_),

            "feature_version": metadata["feature_version"],

            "training_dataset": metadata["source_dataset"]
        })

    except Exception:

        LOGGER.warning(
            "Performance dashboard: active ML model unavailable"
        )

        warnings.append(
            "The active model could not be verified."
        )

    robust = read_report(

        REPORT_DIR / "robust"
        / "robust_evaluation.json",

        warnings
    )

    splits = read_report(

        REPORT_DIR / "robust"
        / "split_summary.json",

        warnings
    )

    url_models = []

    names = {

        "original_random_forest":
            "Original Random Forest",

        "hannousse_logistic_regression":
            "Hannousse Logistic Regression",

        "hannousse_random_forest":
            "Hannousse Random Forest"
    }

    for key, label in names.items():

        metrics = robust.get(
            "test_results", {}
        ).get(key)

        if not isinstance(metrics, dict):

            continue

        url_models.append({

            "model_name": key,

            "label": label,

            **select_metrics(metrics)
        })

    subgroups = []

    selected_model = robust.get(
        "selected_candidate"
    )

    if selected_model == "hannousse_random_forest":

        selected_subgroups = robust.get(

            "subgroup_results", {}

        ).get(selected_model, {})

        for key in (

            "root",

            "non_root",

            "https",

            "non_https",

            "https_non_root",

            "http_non_root"
        ):

            data = selected_subgroups.get(key)

            if not isinstance(data, dict):

                continue

            subgroups.append({

                "subgroup": key,

                "legitimate": data.get("legitimate"),

                "phishing": data.get("phishing"),

                **select_metrics(data)
            })

    split_counts = {}

    for name in (
        "train",
        "validation",
        "test"
    ):

        data = splits.get(name, {})

        split_counts[name] = {

            "samples": data.get("samples"),

            "unique_domains": data.get("unique_domains"),

            "legitimate": data.get("legitimate"),

            "phishing": data.get("phishing")
        }

    current = read_report(

        REPORT_DIR / "hybrid_evaluation.json",

        warnings
    )

    policies = []

    historical = [

        (
            "Rules only",
            current,
            "rules_all_emails"
        ),

        (
            "Hybrid V1",
            read_report(

                REPORT_DIR / "hybrid_v1"
                / "hybrid_evaluation.json",

                warnings
            ),
            "hybrid_all_emails"
        ),

        (
            "Hybrid V2",
            read_report(

                REPORT_DIR / "hybrid_v2"
                / "hybrid_evaluation.json",

                warnings
            ),
            "hybrid_all_emails"
        ),

        (
            "Hybrid V3",
            current,
            "hybrid_all_emails"
        )
    ]

    current_matches = (

        active["status"] == "available"

        and current.get("model_version")
        == active.get("model_version")

        and current.get("policy_version")
        == POLICY_VERSION

        and current.get("model_threshold")
        == active.get("threshold")
    )

    if not current_matches:

        warnings.append(
            "The current email evaluation is missing "
            "or does not match the active deployment."
        )

    for label, report, key in historical:

        if label == "Hybrid V3" and not current_matches:

            continue

        if (
            label == "Hybrid V2"
            and report.get("policy_version") != "2.0.0"
        ):

            continue

        metrics = report.get(
            "comparison", {}
        ).get(key)

        if not isinstance(metrics, dict):

            continue

        policies.append({

            "label": label,

            **select_metrics(metrics)
        })

    email = {}

    if current_matches:

        latency = current.get("latency", {})

        email = {

            "total_emails":
                current.get("total_emails"),

            "covered_emails":
                current.get("ml_covered_emails"),

            "abstentions":
                current.get("ml_abstentions"),

            "analyzed_urls":
                current.get("ml_analyzed_url_count"),

            "raw_warning_emails":
                current.get("raw_ml_warning_emails"),

            "eligible_urls":
                current.get("ml_eligible_url_count"),

            "signal_differences":
                current.get("disagreements"),

            "review_rate":
                current.get("hybrid_review_rate"),

            "pipeline_mean_ms":
                latency.get("pipeline_mean_ms"),

            "pipeline_p95_ms":
                latency.get("pipeline_p95_ms"),

            "ml_mean_ms":
                latency.get("ml_mean_ms"),

            "ml_p95_ms":
                latency.get("ml_p95_ms"),

            "raw_ml_metrics": select_metrics(

                current.get("comparison", {})
                .get("ml_only_covered", {})
            )
        }

    return {

        "active_model": active,

        "url_benchmark": {

            "dataset": "Hannousse",

            "selected_candidate": selected_model,

            "splits": split_counts,

            "models": url_models,

            "subgroups": subgroups
        },

        "email_benchmark": {

            "dataset": "Synthetic email corpus",

            "matches_active_deployment":
                current_matches,

            "policies": policies,

            "current": email
        },

        "warnings": warnings,

        "limitations": [

            "URL classification and email classification "
            "are different evaluation tasks.",

            "Candidate models were evaluated on a "
            "domain-disjoint test partition.",

            "The original RF was evaluated across "
            "data sources on that same test partition.",

            "The email corpus is synthetic and is "
            "not a representative operational benchmark.",

            "Hybrid V3 uses ML as advisory evidence "
            "without automatically changing email verdicts.",

            "URL scores are not calibrated email-level "
            "phishing probabilities.",

            "Pipeline latency excludes browser and "
            "HTTP request overhead."
        ]
    }
