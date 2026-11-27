
"""Offline URL classification and explainable hybrid assessment."""

from functools import lru_cache
from pathlib import Path

import hashlib
import io
import json
import logging
import math
import time

import joblib
import numpy as np
import sklearn
import tldextract

from sklearn.ensemble import RandomForestClassifier

from .url_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    inspect_url,
)

from .urls import extract_links
from .deployed_model import (
    ADVISORY_SCOPE_VERSION as SCOPE_VERSION,
    POLICY_VERSION,
    load_deployed_model as load_model,
    build_hybrid,
)


ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = ROOT / "models"

LOGGER = logging.getLogger(__name__)

MAX_EXPLANATIONS = 10
# Deployment policy version is imported above.


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=1)
def load_original_model():
    """Load only the locally trained, trusted model artifact."""

    metadata = json.loads(
        (MODEL_DIR / "model_metadata.json")
        .read_text(encoding="utf-8")
    )

    dataset_meta = json.loads(
        (ROOT / "reports" / "ml" / "dataset_summary.json")
        .read_text(encoding="utf-8")
    )

    if metadata["model_name"] != "random_forest":
        raise ValueError("Unexpected deployment model")

    if metadata["artifact"] != "random_forest.joblib":
        raise ValueError("Unexpected artifact filename")

    if metadata["feature_version"] != FEATURE_VERSION:
        raise ValueError("Feature version mismatch")

    if tuple(metadata["feature_names"]) != FEATURE_NAMES:
        raise ValueError("Feature order mismatch")

    if metadata["sklearn_version"] != sklearn.__version__:
        raise ValueError("Scikit-learn version mismatch")

    if (
        dataset_meta["tldextract_version"]
        != tldextract.__version__
    ):
        raise ValueError("Domain extraction version mismatch")

    if (
        metadata["dataset_sha256"]
        != dataset_meta["processed_sha256"]
    ):
        raise ValueError("Dataset metadata mismatch")

    feature_hash = sha256_bytes(
        Path(__file__).with_name(
            "url_features.py"
        ).read_bytes()
    )

    if feature_hash != dataset_meta["feature_source_sha256"]:
        raise ValueError("Feature extractor integrity mismatch")

    threshold = float(metadata["threshold"])

    if not math.isfinite(threshold) or not 0 < threshold < 1:
        raise ValueError("Invalid model threshold")

    artifact = (
        MODEL_DIR / "random_forest.joblib"
    ).read_bytes()

    if sha256_bytes(artifact) != metadata["model_sha256"]:
        raise ValueError("Model integrity verification failed")

    # Only trusted local training artifacts may be loaded.
    model = joblib.load(io.BytesIO(artifact))

    if not isinstance(model, RandomForestClassifier):
        raise ValueError("Unexpected classifier type")

    if list(model.classes_) != [0, 1]:
        raise ValueError("Model class mapping mismatch")

    if model.n_features_in_ != len(FEATURE_NAMES):
        raise ValueError("Model feature dimension mismatch")

    model.set_params(n_jobs=1)

    return model, metadata


def node_probability(tree, node):

    counts = tree.value[node][0]

    return float(
        counts[1] / max(float(counts.sum()), 1e-12)
    )


def explain_prediction(model, vector, probability):
    """Explain a prediction using additive decision-path contributions."""

    vector = np.asarray(vector, dtype=np.float32)

    contributions = np.zeros(
        len(FEATURE_NAMES),
        dtype=np.float64
    )

    baseline = 0.0

    for estimator in model.estimators_:

        tree = estimator.tree_
        node = 0

        baseline += node_probability(tree, node)

        while tree.children_left[node] != tree.children_right[node]:

            feature = int(tree.feature[node])

            if vector[feature] <= tree.threshold[node]:
                child = int(tree.children_left[node])
            else:
                child = int(tree.children_right[node])

            change = (
                node_probability(tree, child)
                - node_probability(tree, node)
            )

            contributions[feature] += change

            node = child

    count = len(model.estimators_)

    contributions /= count
    baseline /= count

    reconstructed = (
        baseline + float(contributions.sum())
    )

    if not np.isclose(
        reconstructed,
        probability,
        atol=1e-6,
        rtol=0
    ):
        raise ValueError("Explanation consistency failed")

    order = np.argsort(-np.abs(contributions))

    top = []

    for index in order[:5]:

        value = float(contributions[index])

        top.append({
            "feature": FEATURE_NAMES[index],

            "feature_value": float(vector[index]),

            "contribution": value,

            "direction": (
                "increases_risk"
                if value > 0
                else "decreases_risk"
                if value < 0
                else "neutral"
            )
        })

    return {
        "method": "random_forest_decision_path",

        "baseline_score": baseline,

        "top_features": top,

        "remaining_contribution": float(
            contributions[order[5:]].sum()
        ),

        "reconstructed_score": reconstructed,

        "consistency_error": abs(
            reconstructed - probability
        )
    }


def analyze_ml(plain, html, max_urls=500):

    started = time.perf_counter()

    result = {
        "status": "not_applicable",

        "model_name": None,
        "model_version": None,
        "model_sha256": None,

        "feature_version": FEATURE_VERSION,
        "scope_version": SCOPE_VERSION,

        "threshold": None,

        "extracted_links": 0,
        "analyzed_urls": 0,
        "skipped_urls": 0,
        "non_web_links": 0,
        "duplicate_urls": 0,

        "limit_reached": False,

        "body_limit_possible": (
            len(plain) >= 500000
            or len(html) >= 500000
        ),

        "high_risk_urls": 0,
        "max_risk_score": None,

        "eligible_urls": 0,
        "outside_scope_urls": 0,
        "eligible_high_risk_urls": 0,
        "max_eligible_risk_score": None,

        "predictions": [],
        "explanations_generated": 0,
        "latency_ms": 0.0
    }

    def finish():

        result["latency_ms"] = round(
            (time.perf_counter() - started) * 1000,
            2
        )

        return result

    candidates = extract_links(
        plain,
        html,
        limit=max_urls + 1,
        max_href_length=None
    )

    result["limit_reached"] = (
        len(candidates) > max_urls
    )

    candidates = candidates[:max_urls]

    result["extracted_links"] = len(candidates)

    vectors = []
    records = []
    seen = set()

    for link in candidates:

        raw = link["href"]

        if not raw.lower().startswith(
            ("http:", "https:", "www.", "//")
        ):

            result["non_web_links"] += 1

            continue

        try:

            canonical, domain, features = inspect_url(raw)

            reasons = ["advisory_only_policy"]

        except (ValueError, UnicodeError):

            result["skipped_urls"] += 1

            continue

        if canonical in seen:

            result["duplicate_urls"] += 1

            continue

        seen.add(canonical)

        vectors.append([
            features[name]
            for name in FEATURE_NAMES
        ])

        records.append({

            "url_sha256": sha256_bytes(
                canonical.encode("utf-8")
            ),

            "domain": domain.replace(".", "[.]"),

            "source": link["source"],

            "eligible_for_hybrid": not reasons,

            "scope_reasons": reasons
        })

    incomplete = (
        result["skipped_urls"] > 0
        or result["limit_reached"]
        or result["body_limit_possible"]
    )

    if not vectors:

        if incomplete:
            result["status"] = "partial"

        return finish()

    try:

        model, metadata = load_model()

        X = np.asarray(
            vectors,
            dtype=np.float32
        )

        scores = model.predict_proba(X)[:, 1]

        if not np.isfinite(scores).all():
            raise ValueError("Nonfinite model output")

        threshold = float(metadata["threshold"])

        result.update({

            "status": (
                "partial" if incomplete else "ok"
            ),

            "model_name": metadata["model_name"],

            "model_version": metadata["model_version"],

            "model_sha256": metadata["model_sha256"],

            "threshold": threshold,

            "analyzed_urls": len(records),

            "max_risk_score": float(scores.max()),

            "high_risk_urls": int(
                (scores >= threshold).sum()
            )
        })

        for index, row in enumerate(records):

            probability = float(scores[index])

            row["risk_score"] = probability

            row["prediction"] = (
                "high_risk"
                if probability >= threshold
                else "low_risk"
            )

        eligible_scores = [

            float(scores[index])

            for index, row in enumerate(records)

            if row["eligible_for_hybrid"]
        ]

        result.update({

            "eligible_urls": len(eligible_scores),

            "outside_scope_urls": (
                len(records) - len(eligible_scores)
            ),

            "eligible_high_risk_urls": sum(
                risk >= threshold
                for risk in eligible_scores
            ),

            "max_eligible_risk_score": (
                max(eligible_scores)
                if eligible_scores
                else None
            )
        })

        # Explain the ten highest-scoring unique URLs.
        order = np.argsort(
            -scores,
            kind="stable"
        )

        for index in order[:MAX_EXPLANATIONS]:

            try:

                records[index]["explanation"] = (
                    explain_prediction(
                        model,
                        X[index],
                        float(scores[index])
                    )
                )

                result["explanations_generated"] += 1

            except Exception:

                records[index]["explanation"] = None

                LOGGER.warning(
                    "URL explanation could not be generated"
                )

        result["predictions"] = [
            records[index] for index in order
        ]

    except Exception:

        LOGGER.warning(
            "URL machine learning analysis unavailable"
        )

        result.update({

            "status": "unavailable",

            "analyzed_urls": 0,

            "high_risk_urls": 0,
            "max_risk_score": None,

            "eligible_urls": 0,
            "outside_scope_urls": 0,
            "eligible_high_risk_urls": 0,
            "max_eligible_risk_score": None,

            "predictions": [],
            "explanations_generated": 0,

            "reason": "Model loading or inference failed"
        })

    return finish()


def build_hybrid_v2(rule_verdict, ml):
    """Preserve forensic findings and use applicable ML evidence."""

    status = ml["status"]

    raw_high_risk = (
        ml.get("high_risk_urls", 0) > 0
    )

    eligible_urls = ml.get(
        "eligible_urls", 0
    )

    outside_scope_urls = ml.get(
        "outside_scope_urls", 0
    )

    eligible_high_risk = (
        status in ("ok", "partial")

        and eligible_urls > 0

        and ml.get(
            "eligible_high_risk_urls", 0
        ) > 0
    )

    disagreement = (

        rule_verdict == "clean"
        and eligible_high_risk

    ) or (

        rule_verdict in ("phishing", "suspicious")

        and status == "ok"

        and eligible_urls > 0

        and not eligible_high_risk
    )

    verdict = rule_verdict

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

    elif eligible_high_risk:

        verdict = "suspicious"

        reason = (
            "Applicable URL ML evidence indicates "
            "elevated risk despite a clean rule verdict. "
            "Analyst review is required."
        )

    elif status == "unavailable":

        reason = (
            "ML is unavailable. The rules completed, "
            "but the hybrid assessment is incomplete."
        )

    elif status == "partial":

        reason = (
            "URL analysis was incomplete. "
            "Manual review is required."
        )

    elif outside_scope_urls > 0:

        reason = (
            "Some or all URL predictions fall outside "
            "the model's supported structural scope. "
            "Unsupported predictions do not alter "
            "the forensic verdict."
        )

    elif status == "not_applicable":

        reason = (
            "No supported URLs were available. "
            "Only forensic rules were applicable."
        )

    elif eligible_urls > 0:

        reason = (
            "Neither forensic rules nor applicable ML "
            "predictions identified strong indicators."
        )

    else:

        reason = (
            "No applicable ML decision evidence "
            "was available."
        )

    review = (
        verdict != "clean"

        or disagreement

        or status in (
            "partial",
            "unavailable"
        )
    )

    scope_note = None

    if outside_scope_urls > 0:

        scope_note = (
            f"{outside_scope_urls} URL(s) are outside "
            "the supported model scope. Their scores "
            "are diagnostic only. Consider independent "
            "verification where appropriate."
        )

    return {

        "policy_version": "2.0.0",

        "verdict": verdict,

        "rule_verdict": rule_verdict,

        "ml_status": status,

        "disagreement": disagreement,

        "review_required": review,

        "raw_ml_warning": raw_high_risk,

        "eligible_ml_warning": eligible_high_risk,

        "eligible_urls": eligible_urls,

        "outside_scope_urls": outside_scope_urls,

        "ml_scope_limited": outside_scope_urls > 0,

        "scope_note": scope_note,

        "reason": reason + (
            " No assessment guarantees email legitimacy."
        )
    }
