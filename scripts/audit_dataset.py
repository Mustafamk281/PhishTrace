
import hashlib
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parent.parent

DATASET = (
    ROOT
    / "dataset"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)


def calculate_sha256(path):
    sha = hashlib.sha256()

    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(chunk)

    return sha.hexdigest()


def heading(name):
    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)


def main():

    if not DATASET.is_file():
        raise FileNotFoundError(DATASET)

    columns = pd.read_csv(DATASET, nrows=0).columns.tolist()

    df = pd.read_csv(
        DATASET,
        usecols=["URL", "label"],
        dtype={
            "URL": "string",
            "label": "string"
        },
        low_memory=False
    )

    heading("DATASET OVERVIEW")

    print("Dataset:", DATASET.name)
    print(
        "File size (MB):",
        round(DATASET.stat().st_size / 1024**2, 2)
    )
    print("SHA-256:", calculate_sha256(DATASET))
    print("Total rows:", len(df))
    print("Total original columns:", len(columns))

    heading("COLUMN NAMES")

    for i, col in enumerate(columns, 1):
        print(f"{i}. {col}")

    heading("ORIGINAL CLASS DISTRIBUTION")

    print(df["label"].value_counts(dropna=False))

    heading("DATA QUALITY")

    urls = df["URL"].str.strip()
    labels = df["label"].str.strip()

    print("Missing URLs:", urls.isna().sum())
    print("Blank URLs:", urls.eq("").sum())
    print("Missing labels:", labels.isna().sum())
    print("Blank labels:", labels.eq("").sum())

    valid_labels = labels.isin(["0", "1"])

    print("Invalid labels:", (~valid_labels).sum())

    valid_urls = urls.notna() & urls.ne("").fillna(False)

    clean = pd.DataFrame({
        "URL": urls[valid_urls & valid_labels],
        "label": labels[valid_urls & valid_labels]
    })

    print("Valid rows:", len(clean))
    print("Duplicate URLs:", clean["URL"].duplicated().sum())

    print(
        "Duplicate URL-label pairs:",
        clean.duplicated(subset=["URL", "label"]).sum()
    )

    heading("CONFLICTING LABELS")

    conflicts = clean.groupby("URL")["label"].nunique()

    print(
        "URLs with conflicting labels:",
        (conflicts > 1).sum()
    )

    heading("URL LENGTH STATISTICS")

    print(clean["URL"].str.len().describe())

    heading("URL PROTOCOL DISTRIBUTION")

    protocols = (
        clean["URL"]
        .str.extract(
            r"^([a-zA-Z][a-zA-Z0-9+.-]*):",
            expand=False
        )
        .str.lower()
        .fillna("no_scheme")
    )

    print(protocols.value_counts())

    heading("CLASS DISTRIBUTION AFTER BASIC VALIDATION")

    print(clean["label"].value_counts())

    heading("AUDIT COMPLETE")

    print("Dataset was not modified.")
    print("No URLs were visited.")
    print("No models were trained.")


if __name__ == "__main__":
    main()
