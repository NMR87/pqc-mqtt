"""Recompute the paper's tables and bulk comparison from the published CSV files."""

import csv
from pathlib import Path
from statistics import mean
import sys

import paired
import sweep

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUTPUT = ROOT / "output"


def bulk_gaps():
    """Mean test minus nginx reference in ms, paired within each time window."""
    with (DATA / "bulk/calls.csv").open(newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["series"] == "crossover"
                and r["qos"] == "1" and r["size_B"] == "268435200"]

    def block_mean(condition, block, arm):
        values = [int(r["wall_ns"]) for r in rows if r["condition"] == condition
                  and r["block"] == str(block) and r["arm"] == arm]
        if len(values) != 5:
            raise ValueError(f"Expected five calls for {condition}, block {block}, {arm}")
        return mean(values)

    for condition in ("baseline", "nginx-stunnel"):
        yield mean(block_mean(condition, i, "test") - block_mean(condition, i, "nginx_reference")
                   for i in range(1, 5)) / 1_000_000


def main():
    if sys.version_info < (3, 11) or not __debug__:
        raise SystemExit("Run with Python 3.11 or later and assertions enabled.")
    dest = OUTPUT / "sweep"
    dest.mkdir(parents=True, exist_ok=True)
    sweep.analyse(DATA / "sweep", dest)
    paired.analyse(OUTPUT / "paired")
    baseline, mixed = bulk_gaps()
    print("Table 3        output/sweep/table3_d04.csv")
    print("Tables A.6–7   output/paired/table_A6.txt and table_A7.txt")
    print(f"Bulk transfer  {baseline:.0f} ms (stunnel pair) and {mixed:.0f} ms "
          "(nginx to stunnel) above the nginx pair")


if __name__ == "__main__":
    main()
