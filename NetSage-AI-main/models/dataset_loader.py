"""
models/dataset_loader.py - CICIDS2017 loading and preprocessing helpers.

Responsibilities:
    - Load and concatenate all CSV files from a directory
    - Normalize column names
    - Clean invalid values (inf -> NaN, drop NaN rows)
    - Build numeric feature matrix and normalized label series
"""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from glob import glob
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from utils.logger import setup_logger

logger = setup_logger("models.dataset_loader")

INTERNAL_SUBNET = ipaddress.ip_network("192.168.10.0/24")

DROP_COLUMNS = {
    "flow_id",
    "source_ip",
    "destination_ip",
    "timestamp",
}


def normalize_column_name(name: str) -> str:
    """Normalize raw column names to snake_case lowercase."""
    return str(name).strip().lower().replace("/", "_").replace(" ", "_")


def _read_csv_files(data_dir: str) -> List[pd.DataFrame]:
    """Read all CSV files under the given directory."""
    pattern = os.path.join(data_dir, "*.csv")
    csv_paths = sorted(glob(pattern))
    if not csv_paths:
        raise FileNotFoundError(f"No CSV files found in: {data_dir}")

    logger.info("Loading CICIDS2017 CSV files from %s", data_dir)
    logger.info("CSV files found: %d", len(csv_paths))

    frames: List[pd.DataFrame] = []
    for path in csv_paths:
        logger.info("Reading %s", os.path.basename(path))
        try:
            frames.append(pd.read_csv(path, low_memory=False))
        except UnicodeDecodeError:
            frames.append(pd.read_csv(path, low_memory=False, encoding="latin1"))
    return frames


@lru_cache(maxsize=65536)
def _is_internal_ip_str(ip_str: str) -> Optional[bool]:
    """Return True if ip_str is in INTERNAL_SUBNET, False if external, None if invalid."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    return ip_obj in INTERNAL_SUBNET


def _is_internal_ip(ip_value: object) -> Optional[bool]:
    """Safely check whether an IP cell value belongs to INTERNAL_SUBNET."""
    if ip_value is None or pd.isna(ip_value):
        return None
    ip_str = str(ip_value).strip()
    if not ip_str:
        return None
    return _is_internal_ip_str(ip_str)


def filter_incoming_traffic(df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """Filter DataFrame to retain only incoming traffic (external -> internal).

    Internal subnet: 192.168.10.0/24.
    Rows with missing or invalid Source IP / Destination IP are skipped.
    """
    if "source_ip" not in df.columns or "destination_ip" not in df.columns:
        raise ValueError(
            "Dataset must contain 'Source IP' and 'Destination IP' columns for incoming traffic filtering."
        )

    total_flows = len(df)
    incoming_mask = np.zeros(total_flows, dtype=bool)
    incoming_count = 0
    outgoing_count = 0
    internal_count = 0
    other_count = 0
    skipped_count = 0

    src_ips = df["source_ip"].tolist()
    dst_ips = df["destination_ip"].tolist()

    for idx, (src_ip, dst_ip) in enumerate(zip(src_ips, dst_ips)):
        src_internal = _is_internal_ip(src_ip)
        dst_internal = _is_internal_ip(dst_ip)

        if src_internal is None or dst_internal is None:
            skipped_count += 1
            continue

        if not src_internal and dst_internal:
            incoming_mask[idx] = True
            incoming_count += 1
        elif src_internal and not dst_internal:
            outgoing_count += 1
        elif src_internal and dst_internal:
            internal_count += 1
        else:
            other_count += 1

    incoming_df = df.loc[incoming_mask].copy()

    labels_norm = incoming_df["label"].astype(str).str.strip().str.upper()
    benign_count = int((labels_norm == "BENIGN").sum())
    attack_count = int((labels_norm != "BENIGN").sum())

    stats: Dict[str, int] = {
        "total_flows": total_flows,
        "incoming_flows": incoming_count,
        "outgoing_flows": outgoing_count,
        "internal_flows": internal_count,
        "other_flows": other_count,
        "skipped_invalid_ip": skipped_count,
        "incoming_benign": benign_count,
        "incoming_attack": attack_count,
    }

    summary = (
        f"Traffic Filtering Summary:\n"
        f"  Total flows:               {total_flows}\n"
        f"  Incoming flows:            {incoming_count}\n"
        f"  Outgoing flows:            {outgoing_count}\n"
        f"  Internal flows:            {internal_count}\n"
        f"  Other flows:               {other_count}\n"
        f"  Skipped (missing/invalid): {skipped_count}\n"
        f"  Incoming BENIGN:           {benign_count}\n"
        f"  Incoming Attack:           {attack_count}"
    )
    print(summary)
    logger.info("\n%s", summary)

    return incoming_df, stats


def load_cicids_dataframe(data_dir: str) -> pd.DataFrame:
    """Load and clean CICIDS2017 CSV files into one DataFrame."""
    if not data_dir or not isinstance(data_dir, str):
        raise ValueError("data_dir must be a non-empty string.")

    if not os.path.isdir(data_dir):
        raise FileNotFoundError(f"Dataset directory not found: {data_dir}")

    frames = _read_csv_files(data_dir)
    df = pd.concat(frames, ignore_index=True)

    df.columns = [normalize_column_name(c) for c in df.columns]
    if "label" not in df.columns:
        raise ValueError("Required column 'label' was not found in CICIDS dataset.")

    df, _ = filter_incoming_traffic(df)

    before = len(df)
    df = df.replace([np.inf, -np.inf], np.nan).dropna(axis=0, how="any")
    dropped = before - len(df)
    if dropped:
        logger.info("Dropped rows with NaN/inf values: %d", dropped)

    logger.info("Dataset loaded. Rows: %d | Columns: %d", len(df), len(df.columns))
    return df


def prepare_features_and_labels(df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
    """Create numeric feature matrix and normalized labels."""
    if "label" not in df.columns:
        raise ValueError("Input DataFrame must include a 'label' column.")

    labels = (
        df["label"]
        .astype(str)
        .str.strip()
        .str.lower()
        .str.replace(" ", "_", regex=False)
    )
    labels = labels.where(labels != "benign", "normal")

    feature_df = df.drop(columns=[c for c in DROP_COLUMNS if c in df.columns] + ["label"])
    feature_df = feature_df.select_dtypes(include=["number"]).copy()

    if feature_df.empty:
        raise ValueError("No numeric features available after CICIDS preprocessing.")

    logger.info("Numeric features selected: %d", feature_df.shape[1])
    return feature_df, labels


def load_cicids_features_labels(data_dir: str) -> Tuple[pd.DataFrame, pd.Series]:
    """Load CICIDS data from disk and return (X, y)."""
    df = load_cicids_dataframe(data_dir)
    return prepare_features_and_labels(df)
