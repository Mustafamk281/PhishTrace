
"""Audit an external URL dataset without visiting URLs."""

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine.url_features import inspect_url


SOURCE = ROOT / "dataset" / "LegitPhish.csv"

ORIGINAL = (
    ROOT / "dataset" / "processed"
    / "url_dataset.npz"
)

OUTPUT = ROOT / "reports" / "ml"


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


def summarize(frame):

    rows = []

    for label, name in [
        (0, "legitimate"),
        (1, "phishing")
    ]:

        subset = frame[
            frame["label"] == label
        ]

        count = len(subset)

        root = subset["root"]

        https = subset["https"]

        rows.append({

            "class": name,

            "samples": count,

            "unique_domains":
                int(subset["group"].nunique()),

            "root_urls": int(root.sum()),

            "non_root_urls":
                int((~root).sum()),

            "https_urls":
                int(https.sum()),

            "non_https_urls":
                int((~https).sum()),

            "https_root":
                int((https & root).sum()),

            "https_non_root":
                int((https & ~root).sum()),

            "non_https_root":
                int((~https & root).sum()),

            "non_https_non_root":
                int((~https & ~root).sum()),

            "non_root_domains": int(
                subset.loc[
                    ~root, "group"
                ].nunique()
            ),

            "non_root_fraction": (
                float((~root).mean())
                if count else None
            ),

            "https_fraction": (
                float(https.mean())
                if count else None
            )
        })

    print(
        pd.DataFrame(rows)
        .round(4)
        .to_string(index=False)
    )

    return rows


def main():

    if not SOURCE.is_file():

        raise FileNotFoundError(
            f"Dataset not found: {SOURCE}"
        )

    OUTPUT.mkdir(
        parents=True,
        exist_ok=True
    )

    heading("EXTERNAL DATASET OVERVIEW")

    columns = pd.read_csv(
        SOURCE, nrows=0
    ).columns.tolist()

    print("File:", SOURCE.name)

    print(
        "File size MB:",
        round(
            SOURCE.stat().st_size / 1024**2,
            2
        )
    )

    print("Columns:", columns)

    normalized = {
        column.strip().casefold(): column
        for column in columns
    }

    url_col = normalized.get("url")

    label_col = (
        normalized.get("classlabel")
        or normalized.get("label")
    )

    if not url_col or not label_col:

        raise ValueError(
            "Expected URL and ClassLabel columns. "
            "Check the printed CSV column names."
        )

    frame = pd.read_csv(
        SOURCE,
        usecols=[url_col, label_col],
        dtype="string"
    )

    frame = frame[
        [url_col, label_col]
    ].copy()

    frame.columns = ["URL", "label"]

    original_count = len(frame)

    frame["URL"] = frame["URL"].str.strip()

    frame["label"] = frame["label"].str.strip()

    print("Original records:", original_count)

    print(
        "Original label distribution:\n",
        frame["label"].value_counts(
            dropna=False
        )
    )

    frame = frame.dropna(
        subset=["URL", "label"]
    )

    invalid_labels = ~frame["label"].isin(
        ["0", "1"]
    )

    if invalid_labels.any():

        raise ValueError(
            "Unexpected labels. "
            "Verify the dataset label mapping."
        )

    frame = frame[
        frame["URL"].ne("")
    ].copy()

    invalid_basic = (
        original_count - len(frame)
    )

    before = len(frame)

    frame = frame.drop_duplicates(
        subset=["URL", "label"]
    )

    raw_duplicates = before - len(frame)

    heading("EXTRACTING SHARED URL FEATURES")

    records = []

    invalid_syntax = 0

    for i, (url, label) in enumerate(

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

            root = (
                features["path_length"] == 1

                and features["query_length"] == 0

                and features["fragment_length"] == 0
            )

            records.append({

                "url_hash": hashlib.sha256(
                    canonical.encode("utf-8")
                ).hexdigest(),

                "group": group,

                # LegitPhish original labels:
                # 1 = legitimate, 0 = phishing.
                #
                # PhishTrace internal labels:
                # 0 = legitimate, 1 = phishing.

                "label": (
                    1 if label == "0"
                    else 0
                ),

                "root": bool(root),

                "https": bool(
                    features["has_https"]
                )
            })

        except (ValueError, UnicodeError):

            invalid_syntax += 1

        if i % 20000 == 0:

            print(
                f"Processed {i:,}/{len(frame):,}",
                flush=True
            )

    if not records:

        raise RuntimeError(
            "No valid external URLs"
        )

    cleaned = pd.DataFrame(records)

    conflicts = (

        cleaned.groupby(
            "url_hash"
        )["label"].transform("nunique")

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
        subset="url_hash"
    ).reset_index(drop=True)

    normalized_duplicates = (
        before - len(cleaned)
    )

    heading("EXTERNAL DATA QUALITY")

    print("Invalid basic records:", invalid_basic)

    print("Raw duplicates:", raw_duplicates)

    print("Invalid URL syntax:", invalid_syntax)

    print("Conflicting rows:", conflicting_rows)

    print(
        "Normalized duplicates:",
        normalized_duplicates
    )

    print("Cleaned samples:", len(cleaned))

    heading("EXTERNAL STRUCTURAL DISTRIBUTION")

    complete_summary = summarize(cleaned)

    heading("OVERLAP WITH ORIGINAL PHIUSIIL DATASET")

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

        names = original[
            "feature_names"
        ].tolist()

        X_val = original["X"][
            original["val"]
        ]

        y_val = original["y"][
            original["val"]
        ]

    matching_urls = cleaned[
        "url_hash"
    ].isin(original_hashes)

    matching_domains = cleaned[
        "group"
    ].isin(original_groups)

    print(
        "Exact normalized URL overlap:",
        int(matching_urls.sum())
    )

    print(
        "Records with overlapping domains:",
        int(matching_domains.sum())
    )

    independent = cleaned.loc[
        ~matching_domains & ~matching_urls
    ].copy()

    print(
        "Samples remaining after strict "
        "cross-dataset exclusion:",
        len(independent)
    )

    heading("DOMAIN-INDEPENDENT EXTERNAL SUBSET")

    independent_summary = summarize(
        independent
    )

    heading("ORIGINAL JOINT HTTPS + ROOT VALIDATION SUPPORT")

    columns_by_name = {
        name: i
        for i, name in enumerate(names)
    }

    supported = (

        (
            X_val[
                :, columns_by_name["has_https"]
            ] == 1
        )

        & (
            X_val[
                :, columns_by_name["path_length"]
            ] == 1
        )

        & (
            X_val[
                :, columns_by_name["query_length"]
            ] == 0
        )

        & (
            X_val[
                :, columns_by_name["fragment_length"]
            ] == 0
        )
    )

    validation_support = {

        "https_root_legitimate": int(
            (
                supported & (y_val == 0)
            ).sum()
        ),

        "https_root_phishing": int(
            (
                supported & (y_val == 1)
            ).sum()
        )
    }

    print(json.dumps(
        validation_support,
        indent=2
    ))

    summary = {

        "dataset": SOURCE.name,

        "dataset_sha256":
            sha256_file(SOURCE),

        "original_records": original_count,

        "invalid_basic_records": invalid_basic,

        "raw_duplicates": raw_duplicates,

        "invalid_url_syntax": invalid_syntax,

        "conflicting_rows": conflicting_rows,

        "normalized_duplicates":
            normalized_duplicates,

        "cleaned_records": len(cleaned),

        "exact_url_overlap":
            int(matching_urls.sum()),

        "overlapping_domain_records":
            int(matching_domains.sum()),

        "domain_independent_records":
            len(independent),

        "full_dataset_structure":
            complete_summary,

        "independent_dataset_structure":
            independent_summary,

        "original_validation_support":
            validation_support
    }

    path = OUTPUT / "external_dataset_audit.json"

    path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    heading("EXTERNAL DATASET AUDIT COMPLETE")

    print("Saved:", path)

    print("No URLs were visited.")

    print("No models were trained.")

    print("Original datasets and models unchanged.")


if __name__ == "__main__":

    main()
