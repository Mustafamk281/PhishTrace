
"""Train and evaluate classical offline URL classifiers."""

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
    roc_curve,
    precision_recall_curve,
    ConfusionMatrixDisplay,
    classification_report,
)


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine.url_features import (
    FEATURE_NAMES,
    FEATURE_VERSION
)


SEED = 42

DATA_DIR = ROOT / "dataset" / "processed"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports" / "ml"

DATA_PATH = DATA_DIR / "url_dataset.npz"


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def save_json(path, data):
    temp = path.with_suffix(path.suffix + ".tmp")

    temp.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8"
    )

    temp.replace(path)


def select_threshold(y, scores):
    """Choose a threshold using validation F1 only."""

    precision, recall, thresholds = (
        precision_recall_curve(y, scores)
    )

    f1_values = (
        2 * precision[:-1] * recall[:-1]
        / np.maximum(
            precision[:-1] + recall[:-1],
            1e-12
        )
    )

    if not len(thresholds):
        raise RuntimeError(
            "No validation thresholds available"
        )

    # Higher threshold breaks numerical ties.
    best = np.flatnonzero(
        np.isclose(
            f1_values,
            f1_values.max(),
            rtol=0,
            atol=1e-12
        )
    )[-1]

    return float(thresholds[best])


def compute_metrics(y, scores, threshold):
    predictions = (
        scores >= threshold
    ).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "samples": int(len(y)),
        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(y, predictions)
        ),

        "precision": float(
            precision_score(
                y, predictions, zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y, predictions, zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y, predictions, zero_division=0
            )
        ),

        "roc_auc": float(
            roc_auc_score(y, scores)
        ),

        "average_precision": float(
            average_precision_score(y, scores)
        ),

        "false_positive_rate": float(
            fp / max(fp + tn, 1)
        ),

        "false_negative_rate": float(
            fn / max(fn + tp, 1)
        ),

        "specificity": float(
            tn / max(tn + fp, 1)
        ),

        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),

        "classification_report": classification_report(
            y,
            predictions,
            labels=[0, 1],
            target_names=["legitimate", "phishing"],
            output_dict=True,
            zero_division=0
        )
    }


def benchmark(model, X):
    """Measure warm single-URL model inference latency."""

    count = min(128, len(X))

    indices = np.linspace(
        0, len(X) - 1, count
    ).astype(int)

    for index in indices[:5]:
        model.predict_proba(
            X[index:index + 1]
        )

    timings = []

    for index in indices:
        started = time.perf_counter()

        model.predict_proba(
            X[index:index + 1]
        )

        timings.append(
            (time.perf_counter() - started) * 1000
        )

    started = time.perf_counter()

    model.predict_proba(X)

    batch_seconds = (
        time.perf_counter() - started
    )

    return {
        "single_url_samples": count,
        "mean_ms": float(np.mean(timings)),
        "p50_ms": float(np.percentile(timings, 50)),
        "p95_ms": float(np.percentile(timings, 95)),
        "max_ms": float(np.max(timings)),
        "batch_urls_per_second": float(
            len(X) / max(batch_seconds, 1e-9)
        )
    }


def load_or_train(
    name, estimator, X_train, y_train,
    signature
):
    model_path = MODEL_DIR / f"{name}.joblib"

    checkpoint = (
        MODEL_DIR / f"{name}_training.json"
    )

    if model_path.exists() and checkpoint.exists():
        saved = json.loads(
            checkpoint.read_text(
                encoding="utf-8"
            )
        )

        if (
            saved.get("signature") == signature
            and saved.get("model_sha256")
            == sha256_file(model_path)
        ):
            print(
                f"\nReusing completed {name} model",
                flush=True
            )

            # Only locally generated, trusted model files.
            return (
                joblib.load(model_path),
                saved,
                model_path
            )

    print(f"\nTraining {name}...", flush=True)

    started = time.perf_counter()

    estimator.fit(X_train, y_train)

    training_seconds = (
        time.perf_counter() - started
    )

    # Use single-threaded inference in the application.
    if isinstance(
        estimator, RandomForestClassifier
    ):
        estimator.set_params(n_jobs=1)

    temp_model = model_path.with_suffix(
        ".joblib.tmp"
    )

    joblib.dump(
        estimator, temp_model, compress=3
    )

    temp_model.replace(model_path)

    information = {
        "signature": signature,
        "training_seconds": training_seconds,
        "model_sha256": sha256_file(model_path),
        "size_mb": (
            model_path.stat().st_size / 1024**2
        )
    }

    save_json(checkpoint, information)

    print(
        f"Training complete: "
        f"{training_seconds:.2f} seconds",
        flush=True
    )

    return estimator, information, model_path


def save_confusion_plot(name, metrics):
    matrix = np.asarray([
        [metrics["tn"], metrics["fp"]],
        [metrics["fn"], metrics["tp"]]
    ])

    fig, ax = plt.subplots(figsize=(6, 5))

    ConfusionMatrixDisplay(
        matrix,
        display_labels=["Legitimate", "Phishing"]
    ).plot(
        ax=ax,
        cmap="Blues",
        colorbar=False
    )

    ax.set_title(name.replace("_", " ").title())

    fig.tight_layout()

    fig.savefig(
        REPORT_DIR / f"{name}_confusion_matrix.png",
        dpi=160
    )

    plt.close(fig)


def save_feature_importance(name, model):
    if name == "logistic_regression":
        coefficients = (
            model.named_steps["classifier"]
            .coef_[0]
        )

        importance = np.abs(coefficients)

        frame = pd.DataFrame({
            "feature": FEATURE_NAMES,
            "coefficient": coefficients,
            "importance": importance
        })

    else:
        importance = model.feature_importances_

        frame = pd.DataFrame({
            "feature": FEATURE_NAMES,
            "importance": importance
        })

    frame = frame.sort_values(
        "importance", ascending=False
    )

    frame.to_csv(
        REPORT_DIR / f"{name}_feature_importance.csv",
        index=False
    )

    top = frame.head(15).sort_values(
        "importance"
    )

    fig, ax = plt.subplots(figsize=(9, 6))

    ax.barh(
        top["feature"], top["importance"]
    )

    ax.set_title(
        name.replace("_", " ").title()
        + " — Global Feature Importance"
    )

    ax.set_xlabel("Importance")

    fig.tight_layout()

    fig.savefig(
        REPORT_DIR / f"{name}_feature_importance.png",
        dpi=160
    )

    plt.close(fig)


def main():
    MODEL_DIR.mkdir(
        parents=True, exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True, exist_ok=True
    )

    dataset_meta = json.loads(
        (DATA_DIR / "dataset_metadata.json")
        .read_text(encoding="utf-8")
    )

    dataset_hash = sha256_file(DATA_PATH)

    assert (
        dataset_hash
        == dataset_meta["processed_sha256"]
    )

    assert (
        dataset_meta["feature_version"]
        == FEATURE_VERSION
    )

    assert (
        dataset_meta["feature_source_sha256"]
        == sha256_file(
            ROOT / "app" / "engine"
            / "url_features.py"
        )
    )

    with np.load(
        DATA_PATH, allow_pickle=False
    ) as data:

        X = data["X"]
        y = data["y"]

        train = data["train"]
        val = data["val"]
        test = data["test"]

        groups = data["groups"]

        rule_scores = data["rule_scores"]

        names = tuple(
            data["feature_names"].tolist()
        )

    assert names == FEATURE_NAMES

    assert X.shape[1] == len(FEATURE_NAMES)

    assert not (
        set(groups[train]) & set(groups[val])
    )

    assert not (
        set(groups[train]) & set(groups[test])
    )

    assert not (
        set(groups[val]) & set(groups[test])
    )

    X_train, y_train = X[train], y[train]
    X_val, y_val = X[val], y[val]
    X_test, y_test = X[test], y[test]

    print("Training shape:", X_train.shape)
    print("Validation shape:", X_val.shape)
    print("Test shape:", X_test.shape)

    estimators = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),

            ("classifier", LogisticRegression(
                max_iter=1000,
                random_state=SEED
            ))
        ]),

        "random_forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=18,
            min_samples_leaf=3,
            random_state=SEED,
            n_jobs=2
        )
    }

    trained = {}
    validation_results = {}
    thresholds = {}
    training_information = {}

    training_medians = np.median(
        X_train, axis=0
    ).tolist()

    # Phase A: Train and select using validation only.
    for name, estimator in estimators.items():

        signature = {
            "dataset_sha256": dataset_hash,
            "feature_version": FEATURE_VERSION,
            "sklearn_version": sklearn.__version__,
            "seed": SEED,
            "estimator": repr(estimator)
        }

        model, information, model_path = (
            load_or_train(
                name,
                estimator,
                X_train,
                y_train,
                signature
            )
        )

        assert list(model.classes_) == [0, 1]

        val_scores = model.predict_proba(
            X_val
        )[:, 1]

        threshold = select_threshold(
            y_val, val_scores
        )

        val_metrics = compute_metrics(
            y_val,
            val_scores,
            threshold
        )

        thresholds[name] = threshold

        validation_results[name] = val_metrics

        training_information[name] = information

        trained[name] = (model, model_path)

        print(
            f"{name}: "
            f"validation F1={val_metrics['f1']:.4f}, "
            f"threshold={threshold:.4f}",
            flush=True
        )

    selected = max(
        validation_results,
        key=lambda name: (
            validation_results[name]["f1"],
            validation_results[name]["precision"]
        )
    )

    print(
        "\nModel selected using validation:",
        selected
    )

    selection = {
        "selected_model": selected,
        "selection_metric": "validation_f1",
        "thresholds": thresholds,
        "validation_results": validation_results
    }

    save_json(
        REPORT_DIR / "validation_selection.json",
        selection
    )

    # Phase B: Evaluate the fixed models on held-out test.
    all_results = {}
    plot_scores = {}
    comparison = []

    for name, (model, model_path) in trained.items():

        print(f"\nTesting {name}...", flush=True)

        scores = model.predict_proba(
            X_test
        )[:, 1]

        metrics = compute_metrics(
            y_test,
            scores,
            thresholds[name]
        )

        latency = benchmark(model, X_test)

        information = training_information[name]

        model_metadata = {
            "model_name": name,

            "model_version":
                information["model_sha256"][:12],

            "artifact": model_path.name,

            "model_sha256":
                information["model_sha256"],

            "feature_version": FEATURE_VERSION,
            "feature_names": list(FEATURE_NAMES),
            "threshold": thresholds[name],

            "training_feature_medians":
                training_medians,

            "sklearn_version": sklearn.__version__,
            "dataset_sha256": dataset_hash,
            "positive_class": 1,

            "label_mapping": {
                "0": "legitimate",
                "1": "phishing"
            },

            "training_seconds":
                information["training_seconds"],

            "size_mb": information["size_mb"],
            "validation": validation_results[name],
            "test": metrics,
            "inference_latency": latency
        }

        save_json(
            MODEL_DIR / f"{name}_metadata.json",
            model_metadata
        )

        all_results[name] = model_metadata

        plot_scores[name] = scores

        comparison.append({
            "model": name,
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
            "roc_auc": metrics["roc_auc"],

            "average_precision":
                metrics["average_precision"],

            "false_positive_rate":
                metrics["false_positive_rate"],

            "false_negative_rate":
                metrics["false_negative_rate"],

            "threshold": thresholds[name],

            "training_seconds":
                information["training_seconds"],

            "p95_inference_ms": latency["p95_ms"],
            "model_size_mb": information["size_mb"]
        })

        save_confusion_plot(name, metrics)

        save_feature_importance(name, model)

        print(
            json.dumps(metrics, indent=2),
            flush=True
        )

    # URL-only rules baseline on the same test partition.
    assert (rule_scores[test] >= 0).all()

    baseline_scores = rule_scores[test].astype(
        np.float64
    ) / 100

    baseline_metrics = compute_metrics(
        y_test,
        baseline_scores,
        0.30
    )

    all_results["url_rules_only"] = {
        "test": baseline_metrics,
        "note": "Adapted URL-only rule baseline"
    }

    plot_scores["url_rules_only"] = (
        baseline_scores
    )

    comparison.append({
        "model": "url_rules_only",
        **{
            key: baseline_metrics[key]
            for key in (
                "accuracy", "precision",
                "recall", "f1", "roc_auc",
                "average_precision",
                "false_positive_rate",
                "false_negative_rate",
                "threshold"
            )
        }
    })

    save_confusion_plot(
        "url_rules_only",
        baseline_metrics
    )

    table = pd.DataFrame(comparison)

    table.to_csv(
        REPORT_DIR / "model_comparison.csv",
        index=False
    )

    save_json(
        REPORT_DIR / "model_results.json",
        all_results
    )

    save_json(
        MODEL_DIR / "model_metadata.json",
        all_results[selected]
    )

    # ROC curves.
    fig, ax = plt.subplots(figsize=(7, 6))

    for name, scores in plot_scores.items():
        fpr, tpr, _ = roc_curve(
            y_test, scores
        )

        auc = roc_auc_score(
            y_test, scores
        )

        ax.plot(
            fpr, tpr,
            label=f"{name} (AUC={auc:.3f})"
        )

    ax.plot(
        [0, 1], [0, 1], linestyle="--"
    )

    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("Held-out URL ROC Comparison")
    ax.legend()

    fig.tight_layout()

    fig.savefig(
        REPORT_DIR / "roc_comparison.png",
        dpi=160
    )

    plt.close(fig)

    # Precision-recall curves.
    fig, ax = plt.subplots(figsize=(7, 6))

    for name, scores in plot_scores.items():
        precision, recall, _ = (
            precision_recall_curve(
                y_test, scores
            )
        )

        ap = average_precision_score(
            y_test, scores
        )

        ax.plot(
            recall, precision,
            label=f"{name} (AP={ap:.3f})"
        )

    ax.axhline(
        y_test.mean(), linestyle="--"
    )

    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title(
        "Held-out URL Precision-Recall Comparison"
    )

    ax.legend()

    fig.tight_layout()

    fig.savefig(
        REPORT_DIR / "precision_recall_comparison.png",
        dpi=160
    )

    plt.close(fig)

    print("\n" + "=" * 70)
    print("FINAL MODEL COMPARISON")
    print("=" * 70)

    print(
        table.round(4).to_string(index=False)
    )

    print("\nDeployment model:", selected)
    print("Deployment threshold:", thresholds[selected])

    print("\nModels saved to:", MODEL_DIR)
    print("Results saved to:", REPORT_DIR)


if __name__ == "__main__":
    main()
