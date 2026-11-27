
"""Train candidate URL classifiers on a more diverse dataset.

The original deployment model, feature extractor and
experimental reports remain unchanged.

No URLs are visited.
"""

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from sklearn.model_selection import StratifiedGroupKFold

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
    precision_recall_curve
)


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine.url_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    inspect_url
)

from app.engine.url_classifier import load_original_model as load_model


SOURCE = ROOT / "dataset" / "Hannousse.csv"

ORIGINAL = (
    ROOT / "dataset" / "processed"
    / "url_dataset.npz"
)

OUTPUT = ROOT / "reports" / "ml" / "robust"

MODELS = ROOT / "models" / "candidates"

SEED = 42


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def heading(text):

    print("\n" + "=" * 75)
    print(text)
    print("=" * 75)


def save_json(path, data):

    path.write_text(
        json.dumps(
            data,
            indent=2,
            allow_nan=False
        ),
        encoding="utf-8"
    )


def structural_masks(X):

    columns = {
        name: i
        for i, name in enumerate(FEATURE_NAMES)
    }

    root = (

        (X[:, columns["path_length"]] == 1)

        & (X[:, columns["query_length"]] == 0)

        & (X[:, columns["fragment_length"]] == 0)
    )

    https = (
        X[:, columns["has_https"]] == 1
    )

    explicit = (
        X[:, columns["has_explicit_scheme"]] == 1
    )

    return {

        "all": np.ones(
            len(X), dtype=bool
        ),

        "root": root,

        "non_root": ~root,

        "https": https,

        "non_https": ~https,

        "https_root":
            https & root & explicit,

        "https_non_root":
            https & ~root & explicit,

        "http_root":
            ~https & root & explicit,

        "http_non_root":
            ~https & ~root & explicit,

        "missing_explicit_scheme":
            ~explicit
    }


def structural_summary(X, y, groups):

    masks = structural_masks(X)

    rows = []

    for subgroup, mask in masks.items():

        for label, class_name in [
            (0, "legitimate"),
            (1, "phishing")
        ]:

            selected = mask & (y == label)

            rows.append({

                "subgroup": subgroup,

                "class": class_name,

                "samples": int(
                    selected.sum()
                ),

                "unique_domains": int(
                    np.unique(
                        groups[selected]
                    ).size
                )
            })

    return rows


def prepare_data():

    heading("LOADING HANNOUSSE DATASET")

    columns = pd.read_csv(
        SOURCE,
        nrows=0
    ).columns.tolist()

    normalized = {
        column.strip().casefold(): column
        for column in columns
    }

    url_col = normalized.get("url")

    label_col = normalized.get("status")

    if not url_col or not label_col:

        raise ValueError(
            "Expected URL and status columns. "
            f"Actual columns: {columns}"
        )

    frame = pd.read_csv(
        SOURCE,
        usecols=[url_col, label_col],
        dtype="string"
    )

    frame = frame[
        [url_col, label_col]
    ].copy()

    frame.columns = [
        "url", "status"
    ]

    original_count = len(frame)

    frame["status"] = (
        frame["status"]
        .str.strip()
        .str.lower()
    )

    print("Original records:", original_count)

    print(
        frame["status"].value_counts(
            dropna=False
        )
    )

    frame = frame.dropna(
        subset=["url", "status"]
    )

    if not frame["status"].isin(
        ["legitimate", "phishing"]
    ).all():

        raise ValueError(
            "Unexpected label values"
        )

    frame["url"] = frame["url"].str.strip()

    frame = frame.loc[
        frame["url"].ne("")
    ].copy()

    invalid_basic = original_count - len(frame)

    before = len(frame)

    frame = frame.drop_duplicates(
        subset=["url", "status"]
    )

    raw_duplicates = before - len(frame)

    records = []

    invalid_syntax = 0

    for i, (url, status) in enumerate(

        frame.itertuples(
            index=False,
            name=None
        ),

        start=1
    ):

        try:

            canonical, group, features = (
                inspect_url(url)
            )

        except (ValueError, UnicodeError):

            invalid_syntax += 1

            continue

        vector = np.asarray(

            [
                features[name]
                for name in FEATURE_NAMES
            ],

            dtype=np.float32
        )

        if not np.isfinite(vector).all():

            invalid_syntax += 1

            continue

        records.append({

            "hash": hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest(),

            "group": group,

            "label": int(
                status == "phishing"
            ),

            "features": vector
        })

        if i % 2000 == 0:

            print(
                f"Processed {i:,}/{len(frame):,}",
                flush=True
            )

    if not records:

        raise RuntimeError(
            "No valid URLs found"
        )

    cleaned = pd.DataFrame(records)

    conflicts = (

        cleaned.groupby("hash")
        ["label"].transform("nunique")

        > 1
    )

    conflicting_rows = int(
        conflicts.sum()
    )

    cleaned = cleaned.loc[
        ~conflicts
    ].copy()

    before = len(cleaned)

    cleaned = cleaned.drop_duplicates(
        subset="hash"
    )

    normalized_duplicates = (
        before - len(cleaned)
    )

    cleaned_count = len(cleaned)

    with np.load(
        ORIGINAL,
        allow_pickle=False
    ) as original:

        original_groups = set(
            original["groups"].tolist()
        )

        original_hashes = set(
            original["url_hashes"].tolist()
        )

        assert tuple(
            original["feature_names"].tolist()
        ) == FEATURE_NAMES

    domain_overlap = cleaned[
        "group"
    ].isin(original_groups)

    url_overlap = cleaned[
        "hash"
    ].isin(original_hashes)

    # Exclude overlap with every original partition,
    # not merely the original training partition.

    independent = cleaned.loc[
        ~domain_overlap & ~url_overlap
    ].reset_index(drop=True)

    audit = {

        "source_file": SOURCE.name,

        "source_sha256": sha256_file(SOURCE),

        "original_records": original_count,

        "invalid_basic_records": invalid_basic,

        "raw_duplicates_removed": raw_duplicates,

        "invalid_url_syntax": invalid_syntax,

        "conflicting_rows_removed": conflicting_rows,

        "normalized_duplicates_removed":
            normalized_duplicates,

        "cleaned_records": cleaned_count,

        "overlapping_domain_records":
            int(domain_overlap.sum()),

        "overlapping_url_records":
            int(url_overlap.sum()),

        "independent_records":
            len(independent),

        "independent_class_counts": {

            str(label): int(count)

            for label, count in
            independent["label"]
            .value_counts().items()
        }
    }

    heading("DATASET CLEANING AND OVERLAP")

    print(
        json.dumps(audit, indent=2)
    )

    save_json(
        OUTPUT / "dataset_audit.json",
        audit
    )

    if independent.empty:

        raise RuntimeError(
            "No independent records remain"
        )

    X = np.stack(
        independent["features"]
        .to_numpy()
    )

    y = independent["label"].to_numpy(
        dtype=np.int8
    )

    groups = independent["group"].to_numpy(
        dtype=str
    )

    hashes = independent["hash"].to_numpy(
        dtype=str
    )

    assert not (
        set(groups) & original_groups
    )

    assert not (
        set(hashes) & original_hashes
    )

    return X, y, groups, hashes, audit


def split_data(X, y, groups):

    splitter = StratifiedGroupKFold(

        n_splits=5,

        shuffle=True,

        random_state=SEED
    )

    folds = [

        test_indices

        for _, test_indices in
        splitter.split(X, y, groups)
    ]

    splits = {

        "train": np.concatenate(
            folds[2:]
        ),

        "validation": folds[1],

        "test": folds[0]
    }

    names = list(splits)

    for i, first in enumerate(names):

        for second in names[i + 1:]:

            assert not (

                set(groups[splits[first]])

                & set(groups[splits[second]])
            )

            assert not (

                set(splits[first])

                & set(splits[second])
            )

    assert sum(
        len(indices)
        for indices in splits.values()
    ) == len(y)

    return splits


def select_threshold(y, scores):

    precision, recall, thresholds = (
        precision_recall_curve(
            y,
            scores
        )
    )

    if len(thresholds) == 0:

        raise ValueError(
            "No candidate thresholds"
        )

    p = precision[:-1]

    r = recall[:-1]

    f1 = np.divide(

        2 * p * r,

        p + r,

        out=np.zeros_like(p),

        where=(p + r) > 0
    )

    # Only valid interior thresholds are considered.
    valid = (
        (thresholds > 0)
        & (thresholds < 1)
    )

    if not valid.any():

        return 0.5

    candidates = np.flatnonzero(valid)

    best_f1 = f1[candidates].max()

    tied = candidates[
        np.isclose(
            f1[candidates],
            best_f1,
            rtol=0,
            atol=1e-12
        )
    ]

    # Prefer the higher threshold when F1 is tied.
    return float(
        thresholds[tied[-1]]
    )


def metrics(y, scores, threshold):

    if len(y) == 0:

        return {"samples": 0}

    predictions = (
        scores >= threshold
    ).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(

        y,

        predictions,

        labels=[0, 1]

    ).ravel()

    both_classes = (
        np.unique(y).size == 2
    )

    return {

        "samples": len(y),

        "legitimate": int(
            (y == 0).sum()
        ),

        "phishing": int(
            (y == 1).sum()
        ),

        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(
                y, predictions
            )
        ),

        "precision": (

            float(
                precision_score(
                    y,
                    predictions,
                    zero_division=0
                )
            )

            if tp + fp else None
        ),

        "recall": (

            float(
                recall_score(
                    y,
                    predictions,
                    zero_division=0
                )
            )

            if tp + fn else None
        ),

        "f1": (

            float(
                f1_score(
                    y,
                    predictions,
                    zero_division=0
                )
            )

            if 2 * tp + fp + fn else None
        ),

        "roc_auc": (

            float(
                roc_auc_score(y, scores)
            )

            if both_classes else None
        ),

        "average_precision": (

            float(
                average_precision_score(
                    y, scores
                )
            )

            if both_classes else None
        ),

        "false_positive_rate": (

            float(fp / (fp + tn))

            if fp + tn else None
        ),

        "false_negative_rate": (

            float(fn / (fn + tp))

            if fn + tp else None
        ),

        "tp": int(tp),

        "tn": int(tn),

        "fp": int(fp),

        "fn": int(fn)
    }


def evaluate_subgroups(
    X,
    y,
    scores,
    threshold
):

    results = {}

    for name, mask in (
        structural_masks(X).items()
    ):

        results[name] = metrics(

            y[mask],

            scores[mask],

            threshold
        )

    return results


def check_minimum_support(
    split_name,
    X,
    y,
    groups
):

    mask = structural_masks(X)[
        "non_root"
    ]

    min_samples = (

        100 if split_name == "train"
        else 30
    )

    min_domains = (

        20 if split_name == "train"
        else 10
    )

    for label in (0, 1):

        selected = mask & (
            y == label
        )

        samples = int(
            selected.sum()
        )

        domains = int(
            np.unique(
                groups[selected]
            ).size
        )

        if (

            samples < min_samples

            or domains < min_domains

        ):

            raise RuntimeError(

                "Insufficient non-root URL support: "

                f"split={split_name}, "

                f"class={label}, "

                f"samples={samples}, "

                f"domains={domains}"
            )


def main():

    OUTPUT.mkdir(
        parents=True,
        exist_ok=True
    )

    MODELS.mkdir(
        parents=True,
        exist_ok=True
    )

    X, y, groups, hashes, audit = (
        prepare_data()
    )

    heading("DOMAIN-INDEPENDENT DATA STRUCTURE")

    structure = structural_summary(
        X, y, groups
    )

    print(
        pd.DataFrame(structure)
        .to_string(index=False)
    )

    save_json(
        OUTPUT / "dataset_structure.json",
        structure
    )

    splits = split_data(
        X, y, groups
    )

    split_report = {}

    manifest = []

    heading("DOMAIN-EXCLUSIVE SPLITS")

    for name, indices in splits.items():

        split_report[name] = {

            "samples": len(indices),

            "legitimate": int(
                (y[indices] == 0).sum()
            ),

            "phishing": int(
                (y[indices] == 1).sum()
            ),

            "unique_domains": int(
                np.unique(
                    groups[indices]
                ).size
            ),

            "structure": structural_summary(

                X[indices],

                y[indices],

                groups[indices]
            )
        }

        print(

            name,

            "samples:", len(indices),

            "legitimate:",
            split_report[name]["legitimate"],

            "phishing:",
            split_report[name]["phishing"],

            "domains:",
            split_report[name]["unique_domains"]
        )

        for index in indices:

            manifest.append({

                "url_sha256":
                    hashes[index],

                "domain_sha256":
                    hashlib.sha256(
                        groups[index]
                        .encode("utf-8")
                    ).hexdigest(),

                "label":
                    int(y[index]),

                "split": name
            })

    save_json(

        OUTPUT / "split_summary.json",

        split_report
    )

    pd.DataFrame(manifest).to_csv(

        OUTPUT / "split_manifest.csv",

        index=False
    )

    for name, indices in splits.items():

        check_minimum_support(

            name,

            X[indices],

            y[indices],

            groups[indices]
        )

    print(
        "Minimum non-root support checks passed."
    )

    print("Domain overlap: 0")

    train = splits["train"]

    val = splits["validation"]

    test = splits["test"]

    X_train = X[train]

    y_train = y[train]

    X_val = X[val]

    y_val = y[val]

    X_test = X[test]

    y_test = y[test]

    original_model, original_metadata = (
        load_model()
    )

    candidates = {

        "hannousse_logistic_regression":

            make_pipeline(

                StandardScaler(),

                LogisticRegression(

                    max_iter=2000,

                    class_weight="balanced",

                    random_state=SEED
                )
            ),

        "hannousse_random_forest":

            RandomForestClassifier(

                n_estimators=100,

                max_depth=18,

                min_samples_leaf=2,

                class_weight="balanced",

                random_state=SEED,

                n_jobs=2
            )
    }

    fitted = {

        "original_random_forest":
            original_model
    }

    thresholds = {

        "original_random_forest":

            float(
                original_metadata["threshold"]
            )
    }

    training_times = {

        "original_random_forest": None
    }

    validation_results = {}

    original_val_scores = (
        original_model.predict_proba(
            X_val
        )[:, 1]
    )

    validation_results[
        "original_random_forest"
    ] = metrics(

        y_val,

        original_val_scores,

        thresholds[
            "original_random_forest"
        ]
    )

    heading("TRAINING CANDIDATE MODELS")

    for name, model in candidates.items():

        print(
            "\nTraining:", name,
            flush=True
        )

        started = time.perf_counter()

        model.fit(
            X_train,
            y_train
        )

        training_times[name] = (
            time.perf_counter() - started
        )

        assert list(
            model.classes_
        ) == [0, 1]

        scores = model.predict_proba(
            X_val
        )[:, 1]

        threshold = select_threshold(

            y_val,

            scores
        )

        thresholds[name] = threshold

        fitted[name] = model

        validation_results[name] = metrics(

            y_val,

            scores,

            threshold
        )

        print(
            "Training seconds:",
            round(training_times[name], 4)
        )

        print(
            "Validation threshold:",
            threshold
        )

        print(
            "Validation F1:",
            validation_results[name]["f1"]
        )

        print(
            "Validation false-positive rate:",
            validation_results[name][
                "false_positive_rate"
            ]
        )

        artifact = MODELS / (
            name + ".joblib"
        )

        joblib.dump(

            model,

            artifact,

            compress=3
        )

        save_json(

            MODELS / (
                name + "_metadata.json"
            ),

            {

                "model_name": name,

                "artifact": artifact.name,

                "model_sha256":
                    sha256_file(artifact),

                "source_dataset":
                    SOURCE.name,

                "source_dataset_sha256":
                    audit["source_sha256"],

                "split_manifest_sha256":
                    sha256_file(
                        OUTPUT / "split_manifest.csv"
                    ),

                "feature_version":
                    FEATURE_VERSION,

                "feature_names":
                    list(FEATURE_NAMES),

                "feature_source_sha256":
                    sha256_file(
                        ROOT / "app" / "engine"
                        / "url_features.py"
                    ),

                "sklearn_version":
                    sklearn.__version__,

                "positive_class": 1,

                "threshold": threshold,

                "seed": SEED,

                "validation_metrics":
                    validation_results[name],

                "deployment_status":
                    "candidate_only"
            }
        )

    # Choose the best new candidate using validation
    # F1, before computing the held-out test metrics.

    selected = max(

        candidates,

        key=lambda name: (
            validation_results[name]["f1"]
            or 0.0
        )
    )

    heading("VALIDATION MODEL SELECTION")

    print("Selected candidate:", selected)

    save_json(

        OUTPUT / "validation_results.json",

        {

            "selected_candidate": selected,

            "thresholds": thresholds,

            "results": validation_results
        }
    )

    heading("HELD-OUT URL TEST EVALUATION")

    test_results = {}

    subgroup_results = {}

    comparison = []

    prediction_rows = []

    for name, model in fitted.items():

        scores = model.predict_proba(
            X_test
        )[:, 1]

        threshold = thresholds[name]

        result = metrics(

            y_test,

            scores,

            threshold
        )

        test_results[name] = result

        subgroup_results[name] = (
            evaluate_subgroups(

                X_test,

                y_test,

                scores,

                threshold
            )
        )

        comparison.append({

            "model": name,

            **result,

            "training_seconds":
                training_times[name]
        })

        for index, score in enumerate(scores):

            prediction_rows.append({

                "model": name,

                "url_sha256":
                    hashes[test[index]],

                "label":
                    int(y_test[index]),

                "score":
                    float(score),

                "prediction":
                    int(score >= threshold)
            })

    frame = pd.DataFrame(comparison)

    print(
        frame.round(4)
        .to_string(index=False)
    )

    heading("TEST SUBGROUP PERFORMANCE")

    subgroup_rows = []

    for name, subsets in (
        subgroup_results.items()
    ):

        for subgroup, result in (
            subsets.items()
        ):

            subgroup_rows.append({

                "model": name,

                "subgroup": subgroup,

                **result
            })

    subgroup_frame = pd.DataFrame(
        subgroup_rows
    )

    important = subgroup_frame[
        subgroup_frame["subgroup"].isin([

            "root",

            "non_root",

            "https",

            "non_https",

            "https_non_root",

            "http_non_root"
        ])
    ]

    print(

        important[[

            "model",

            "subgroup",

            "samples",

            "legitimate",

            "phishing",

            "accuracy",

            "f1",

            "false_positive_rate",

            "false_negative_rate"

        ]].round(4).to_string(index=False)
    )

    frame.to_csv(

        OUTPUT / "model_comparison.csv",

        index=False
    )

    subgroup_frame.to_csv(

        OUTPUT / "test_subgroups.csv",

        index=False
    )

    pd.DataFrame(prediction_rows).to_csv(

        OUTPUT / "test_predictions.csv",

        index=False
    )

    summary = {

        "source": SOURCE.name,

        "source_sha256":
            audit["source_sha256"],

        "original_model_version":
            original_metadata["model_version"],

        "selected_candidate":
            selected,

        "selection_method":
            "Maximum validation F1",

        "threshold_selection":
            "Candidate validation only",

        "seed":
            SEED,

        "feature_names":
            list(FEATURE_NAMES),

        "feature_version":
            FEATURE_VERSION,

        "validation_results":
            validation_results,

        "test_results":
            test_results,

        "subgroup_results":
            subgroup_results,

        "training_seconds":
            training_times,

        "deployment_status":
            "Original model unchanged",

        "limitations": [

            "The source dataset was collected in 2020.",

            "The candidate models were evaluated "
            "on a held-out partition of their own "
            "training data source.",

            "Domain separation does not eliminate "
            "all dataset collection bias.",

            "The class distribution is not necessarily "
            "representative of operational email traffic.",

            "URL classification performance does not "
            "establish email classification performance."
        ]
    }

    save_json(

        OUTPUT / "robust_evaluation.json",

        summary
    )

    heading("CANDIDATE EXPERIMENT COMPLETE")

    print("Selected candidate:", selected)

    print("Reports:", OUTPUT)

    print("Candidate models:", MODELS)

    print("Original deployment model unchanged.")

    print("Original deployment threshold unchanged.")

    print("No URLs were visited.")


if __name__ == "__main__":

    main()
