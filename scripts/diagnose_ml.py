
"""Diagnose URL classifier distribution shift."""

import sys
import json
import ipaddress
from pathlib import Path
from email import policy
from email.parser import BytesParser

import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine.url_classifier import load_model

from app.engine.url_features import (
    FEATURE_NAMES,
    inspect_url
)

from app.engine.urls import (
    body_texts,
    extract_links
)

from evaluate import load_samples


OUTPUT = ROOT / "reports" / "ml"

DATA = (
    ROOT / "dataset" / "processed"
    / "url_dataset.npz"
)

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32")
)

EXAMPLE_DOMAINS = {
    "example.com",
    "example.org",
    "example.net"
}

RESERVED_SUFFIXES = {
    "example",
    "test",
    "invalid",
    "localhost"
}


def reserved_domain(domain):

    domain = domain.lower().rstrip(".")

    try:
        address = ipaddress.ip_address(domain)

        return any(
            address.version == network.version
            and address in network

            for network in DOCUMENTATION_NETWORKS
        )

    except ValueError:
        pass

    return (
        domain in EXAMPLE_DOMAINS

        or domain.rsplit(".", 1)[-1]
        in RESERVED_SUFFIXES
    )


def heading(text):

    print("\n" + "=" * 75)
    print(text)
    print("=" * 75)


def distribution(values):

    values = np.asarray(
        values, dtype=float
    )

    if not len(values):
        return {}

    return {
        "count": len(values),
        "min": float(values.min()),
        "p25": float(np.percentile(values, 25)),
        "median": float(np.median(values)),
        "mean": float(values.mean()),
        "p75": float(np.percentile(values, 75)),
        "max": float(values.max())
    }


def class_metrics(y, pred):

    if not len(y):
        return {}

    tn, fp, fn, tp = confusion_matrix(
        y, pred, labels=[0, 1]
    ).ravel()

    return {
        "samples": len(y),
        "legitimate": int((y == 0).sum()),
        "phishing": int((y == 1).sum()),

        "accuracy": float(
            accuracy_score(y, pred)
        ),

        "precision": float(
            precision_score(
                y, pred, zero_division=0
            )
        ),

        "recall": (
            float(recall_score(
                y, pred, zero_division=0
            ))
            if tp + fn else None
        ),

        "f1": float(
            f1_score(
                y, pred, zero_division=0
            )
        ),

        "false_positive_rate": (
            float(fp / (fp + tn))
            if fp + tn else None
        ),

        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn)
    }


def main():

    OUTPUT.mkdir(
        parents=True, exist_ok=True
    )

    model, metadata = load_model()

    threshold = float(
        metadata["threshold"]
    )

    with np.load(
        DATA, allow_pickle=False
    ) as dataset:

        X = dataset["X"]
        y = dataset["y"]
        train = dataset["train"]
        val = dataset["val"]
        names = dataset["feature_names"].tolist()

    assert tuple(names) == FEATURE_NAMES

    columns = {
        name: i
        for i, name in enumerate(names)
    }

    path_length = columns["path_length"]

    query_length = columns["query_length"]

    heading("TRAINING DATA STRUCTURAL ANALYSIS")

    structural_summary = {}

    for label, class_name in [
        (0, "legitimate"),
        (1, "phishing")
    ]:

        subset = X[train][y[train] == label]

        root_urls = (
            (subset[:, path_length] == 1)
            & (subset[:, query_length] == 0)
            & (
                subset[
                    :, columns["fragment_length"]
                ] == 0
            )
        )

        structural_summary[class_name] = {
            "samples": len(subset),

            "root_url_fraction":
                float(root_urls.mean()),

            "url_length": distribution(
                subset[:, columns["url_length"]]
            ),

            "path_length": distribution(
                subset[:, path_length]
            ),

            "query_length": distribution(
                subset[:, query_length]
            ),

            "hostname_entropy": distribution(
                subset[:, columns["hostname_entropy"]]
            ),

            "https_fraction": float(
                subset[:, columns["has_https"]].mean()
            )
        }

    print(json.dumps(
        structural_summary, indent=2
    ))

    heading("VALIDATION SUBGROUP PERFORMANCE")

    X_val = X[val]

    y_val = y[val]

    scores = model.predict_proba(
        X_val
    )[:, 1]

    predictions = (
        scores >= threshold
    ).astype(np.int8)

    root_urls = (
        (X_val[:, path_length] == 1)

        & (X_val[:, query_length] == 0)

        & (
            X_val[
                :, columns["fragment_length"]
            ] == 0
        )
    )

    masks = {
        "all_urls": np.ones(
            len(X_val), dtype=bool
        ),

        "root_urls": root_urls,

        "non_root_urls": ~root_urls,

        "short_urls":
            X_val[:, columns["url_length"]] <= 30,

        "longer_urls":
            X_val[:, columns["url_length"]] > 30,

        "https":
            X_val[:, columns["has_https"]] == 1,

        "non_https":
            X_val[:, columns["has_https"]] == 0
    }

    subgroup_results = {}

    for name, mask in masks.items():

        subgroup_results[name] = class_metrics(
            y_val[mask],
            predictions[mask]
        )

    frame = pd.DataFrame([
        {"subgroup": name, **metrics}

        for name, metrics
        in subgroup_results.items()
    ])

    print(
        frame.round(4).to_string(index=False)
    )

    heading("SYNTHETIC EMAIL URL ANALYSIS")

    records = []
    vectors = []

    for path, label in load_samples():

        message = BytesParser(
            policy=policy.default
        ).parsebytes(path.read_bytes())

        plain, html = body_texts(message)

        links = extract_links(
            plain,
            html,
            limit=500,
            max_href_length=None
        )

        seen = set()

        for link in links:

            try:
                canonical, group, features = (
                    inspect_url(link["href"])
                )

            except (ValueError, UnicodeError):
                continue

            if canonical in seen:
                continue

            seen.add(canonical)

            records.append({
                "file": path.name,

                # This is the email label,
                # not an independent URL label.
                "email_label": label,

                "domain": group.replace(
                    ".", "[.]"
                ),

                "reserved_domain":
                    reserved_domain(group),

                "url_length":
                    features["url_length"],

                "path_length":
                    features["path_length"],

                "subdomain_count":
                    features["subdomain_count"],

                "hostname_entropy":
                    features["hostname_entropy"]
            })

            vectors.append([
                features[name]

                for name in FEATURE_NAMES
            ])

    if not vectors:
        raise RuntimeError(
            "No URLs available for diagnosis"
        )

    synthetic_scores = model.predict_proba(
        np.asarray(
            vectors, dtype=np.float32
        )
    )[:, 1]

    for record, risk in zip(
        records, synthetic_scores
    ):

        record["ml_score"] = float(risk)

        record["flagged"] = bool(
            risk >= threshold
        )

    results = pd.DataFrame(records)

    print(
        results.round(4).to_string(index=False)
    )

    heading("SYNTHETIC URL GROUP SUMMARY")

    group_summary = {}

    for label in ["legit", "phishing"]:

        for reserved in [True, False]:

            subset = results[
                (results["email_label"] == label)

                & (
                    results["reserved_domain"]
                    == reserved
                )
            ]

            name = (
                label + "_"
                + (
                    "reserved"
                    if reserved else "other"
                )
            )

            group_summary[name] = {
                "urls": len(subset),

                "flagged": int(
                    subset["flagged"].sum()
                ),

                "scores": distribution(
                    subset["ml_score"]
                )
            }

    print(json.dumps(
        group_summary, indent=2
    ))

    heading("TOP GLOBAL MODEL FEATURES")

    importance = pd.DataFrame({
        "feature": FEATURE_NAMES,

        "importance":
            model.feature_importances_
    }).sort_values(
        "importance", ascending=False
    )

    print(
        importance.head(12)
        .round(5)
        .to_string(index=False)
    )

    results.to_csv(
        OUTPUT / "synthetic_url_diagnostics.csv",
        index=False
    )

    frame.to_csv(
        OUTPUT / "validation_subgroups.csv",
        index=False
    )

    summary = {
        "model_version": metadata["model_version"],

        "threshold": threshold,

        "training_structure": structural_summary,

        "validation_subgroups": subgroup_results,

        "synthetic_groups": group_summary,

        "note": (
            "Synthetic records inherit email labels. "
            "These are diagnostic observations, not "
            "independently labelled URL measurements."
        )
    }

    (
        OUTPUT / "ml_diagnostics.json"
    ).write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    heading("DIAGNOSIS COMPLETE")

    print("Model unchanged.")
    print("Threshold unchanged.")
    print("No URLs were visited.")


if __name__ == "__main__":
    main()
