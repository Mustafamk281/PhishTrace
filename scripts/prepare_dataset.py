
"""Prepare a reproducible, domain-grouped URL dataset."""

import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract

from sklearn.model_selection import GroupShuffleSplit


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine.url_features import (
    FEATURE_NAMES,
    FEATURE_VERSION,
    inspect_url,
)

from app.engine.rules import default_config

from app.engine.domains import (
    is_ip,
    lookalike_of,
    registrable_domain,
)

from urllib.parse import urlsplit, unquote


SEED = 42

SOURCE = (
    ROOT / "dataset"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)

OUTPUT = ROOT / "dataset" / "processed"

REPORTS = ROOT / "reports" / "ml"


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def choose_group_split(
    y, groups, fraction, seed
):
    """Choose a deterministic group split close to target size
    and overall class balance, without fitting any model.
    """

    splitter = GroupShuffleSplit(
        n_splits=12,
        test_size=fraction,
        random_state=seed
    )

    target_prevalence = float(y.mean())

    best = None
    best_cost = float("inf")

    placeholder = np.zeros(len(y))

    for first, second in splitter.split(
        placeholder, y, groups
    ):

        if (
            len(np.unique(y[first])) != 2
            or len(np.unique(y[second])) != 2
        ):
            continue

        size_error = abs(
            len(second) / len(y) - fraction
        )

        balance_error = (
            abs(y[first].mean() - target_prevalence)
            + abs(y[second].mean() - target_prevalence)
        )

        cost = size_error + balance_error

        if cost < best_cost:
            best_cost = cost
            best = (first, second)

    if best is None:
        raise RuntimeError(
            "Could not construct a valid grouped split"
        )

    return best


def summarize_partition(indices, y, groups):
    labels = y[indices]

    return {
        "samples": int(len(indices)),
        "legitimate": int((labels == 0).sum()),
        "phishing": int((labels == 1).sum()),
        "phishing_fraction": float(labels.mean()),
        "unique_domains": int(
            len(np.unique(groups[indices]))
        )
    }


def url_rule_score(url, config):
    """URL-only adaptation of the existing heuristic rules.

    Email-specific rules such as visible anchor-text mismatch
    are excluded because the dataset has no email context.
    """

    parts = urlsplit(
        "http://" + url
        if url.lower().startswith("www.")
        else url
    )

    host = (parts.hostname or "").lower()

    ip_flag = is_ip(host)

    fired = set()

    if ip_flag:
        fired.add("URL-IP-HOST")

    if "xn--" in host:
        fired.add("URL-PUNYCODE")

    if "@" in unquote(parts.netloc):
        fired.add("URL-AT-SIGN")

    if lookalike_of(
        host,
        config["protected_domains"]
    ):
        fired.add("URL-LOOKALIKE")

    if (
        host in config["url_shorteners"]
        or registrable_domain(host)
        in config["url_shorteners"]
    ):
        fired.add("URL-SHORTENER")

    if (
        not ip_flag
        and host.count(".") + 1
        > config["max_subdomains"]
    ):
        fired.add("URL-MANY-SUBDOMAINS")

    if (
        parts.scheme == "http"
        and not url.lower().startswith("www.")
    ):
        fired.add("URL-NO-HTTPS")

    suffix = (
        host.rsplit(".", 1)[-1]
        if "." in host and not ip_flag else ""
    )

    if suffix in config["suspicious_tlds"]:
        fired.add("URL-SUSPICIOUS-TLD")

    return min(
        100,
        sum(
            config["rules"][rule]["weight"]
            for rule in fired
            if config["rules"][rule]["enabled"]
        )
    )


def main():
    started = time.perf_counter()

    OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)

    if not SOURCE.is_file():
        raise FileNotFoundError(SOURCE)

    print("Loading dataset...", flush=True)

    df = pd.read_csv(
        SOURCE,
        usecols=["URL", "label"],
        dtype={
            "URL": "string",
            "label": "string"
        }
    )

    original_rows = len(df)

    df["URL"] = df["URL"].str.strip()
    df["label"] = df["label"].str.strip()

    df = df.dropna(
        subset=["URL", "label"]
    )

    df = df[
        df["URL"].ne("")
        & df["label"].isin(["0", "1"])
    ].copy()

    invalid_basic = original_rows - len(df)

    before_dedup = len(df)

    df = df.drop_duplicates(
        subset=["URL", "label"]
    ).reset_index(drop=True)

    raw_duplicates = before_dedup - len(df)

    print("Original rows:", original_rows)
    print("Invalid basic rows:", invalid_basic)
    print("Raw duplicates removed:", raw_duplicates)

    vectors = np.empty(
        (len(df), len(FEATURE_NAMES)),
        dtype=np.float32
    )

    keys = []
    groups = []
    labels = []

    invalid_syntax = 0

    print("\nExtracting URL features...", flush=True)

    for i, (url, label) in enumerate(
        df.itertuples(index=False, name=None),
        start=1
    ):
        try:
            canonical, group, features = inspect_url(url)

            index = len(keys)

            vectors[index] = [
                features[name]
                for name in FEATURE_NAMES
            ]

            keys.append(canonical)
            groups.append(group)

            # Original: 0 = phishing, 1 = legitimate.
            # Internal: 1 = phishing, 0 = legitimate.
            labels.append(
                1 if label == "0" else 0
            )

        except (ValueError, UnicodeError):
            invalid_syntax += 1

        if i % 25000 == 0:
            print(
                f"Processed {i:,}/{len(df):,}",
                flush=True
            )

    meta = pd.DataFrame({
        "url": keys,
        "group": groups,
        "label": labels
    })

    conflicts = (
        meta.groupby("url")["label"]
        .transform("nunique") > 1
    )

    conflicting_rows = int(conflicts.sum())

    conflicting_urls = int(
        meta.loc[conflicts, "url"].nunique()
    )

    nonconflicting = meta.loc[~conflicts]

    cleaned = nonconflicting.drop_duplicates(
        subset="url"
    )

    normalized_duplicates = (
        len(nonconflicting) - len(cleaned)
    )

    indices = cleaned.index.to_numpy(
        dtype=np.int64
    )

    X = vectors[indices]

    y = cleaned["label"].to_numpy(
        dtype=np.int8
    )

    group_array = cleaned["group"].to_numpy(
        dtype=str
    )

    canonical_urls = cleaned["url"].tolist()

    url_hashes = np.asarray([
        hashlib.sha256(
            url.encode("utf-8")
        ).hexdigest()
        for url in canonical_urls
    ])

    assert np.isfinite(X).all()
    assert len(X) == len(y) == len(group_array)
    assert len(np.unique(url_hashes)) == len(y)
    assert set(np.unique(y)) == {0, 1}

    print("\nCleaning complete")
    print("Invalid URL syntax:", invalid_syntax)
    print("Conflicting normalized URLs:", conflicting_urls)
    print("Rows removed for conflicts:", conflicting_rows)
    print("Normalized duplicates:", normalized_duplicates)
    print("Final dataset size:", len(y))
    print("Feature matrix shape:", X.shape)

    print("\nCreating domain-grouped split...", flush=True)

    train, holdout = choose_group_split(
        y, group_array, 0.30, SEED
    )

    val_local, test_local = choose_group_split(
        y[holdout],
        group_array[holdout],
        0.50,
        SEED + 1
    )

    val = holdout[val_local]
    test = holdout[test_local]

    train_groups = set(group_array[train])
    val_groups = set(group_array[val])
    test_groups = set(group_array[test])

    assert not train_groups & val_groups
    assert not train_groups & test_groups
    assert not val_groups & test_groups

    assert np.array_equal(
        np.sort(np.concatenate([train, val, test])),
        np.arange(len(y))
    )

    partitions = {
        "train": summarize_partition(
            train, y, group_array
        ),
        "validation": summarize_partition(
            val, y, group_array
        ),
        "test": summarize_partition(
            test, y, group_array
        )
    }

    print(json.dumps(partitions, indent=2))

    print("\nDomain overlap: 0")
    print("URL hash overlap: 0")

    print(
        "\nCalculating URL-only rule baseline...",
        flush=True
    )

    config = default_config()

    rule_scores = np.full(
        len(y), -1, dtype=np.int16
    )

    evaluation_indices = np.concatenate(
        [val, test]
    )

    for i, idx in enumerate(
        evaluation_indices, start=1
    ):
        rule_scores[idx] = url_rule_score(
            canonical_urls[idx], config
        )

        if i % 10000 == 0:
            print(
                f"Rules evaluated: "
                f"{i:,}/{len(evaluation_indices):,}",
                flush=True
            )

    data_path = OUTPUT / "url_dataset.npz"

    np.savez_compressed(
        data_path,
        X=X,
        y=y,
        groups=group_array,
        url_hashes=url_hashes,
        train=train,
        val=val,
        test=test,
        rule_scores=rule_scores,
        feature_names=np.asarray(FEATURE_NAMES),
    )

    metadata = {
        "dataset": SOURCE.name,
        "dataset_sha256": sha256_file(SOURCE),
        "processed_sha256": sha256_file(data_path),
        "original_rows": original_rows,
        "invalid_basic_rows": invalid_basic,
        "raw_duplicates_removed": raw_duplicates,
        "invalid_url_syntax": invalid_syntax,
        "normalized_conflicting_urls": conflicting_urls,
        "normalized_conflicting_rows": conflicting_rows,
        "normalized_duplicates_removed":
            normalized_duplicates,
        "final_rows": int(len(y)),
        "feature_version": FEATURE_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "feature_count": len(FEATURE_NAMES),

        "feature_source_sha256": sha256_file(
            ROOT / "app" / "engine"
            / "url_features.py"
        ),

        "tldextract_version": tldextract.__version__,

        "label_mapping": {
            "0": "legitimate",
            "1": "phishing"
        },

        "seed": SEED,
        "split_method": "registrable_domain_grouped",
        "domain_overlap": 0,
        "url_hash_overlap": 0,
        "partitions": partitions,

        "rule_baseline": {
            "threshold": 30,
            "type": "adapted_url_only_rules",
            "configuration": config
        },

        "elapsed_seconds": round(
            time.perf_counter() - started, 2
        )
    }

    metadata_path = OUTPUT / "dataset_metadata.json"

    metadata_path.write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    (REPORTS / "dataset_summary.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    print("\nDATASET PREPARATION COMPLETE")
    print("Saved:", data_path)
    print("Saved:", metadata_path)
    print(
        "Elapsed seconds:",
        metadata["elapsed_seconds"]
    )
    print("No URLs were visited.")


if __name__ == "__main__":
    main()
