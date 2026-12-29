# cesauth — Changelog & ROADMAP Archive

This directory holds historical CHANGELOG entries and ROADMAP shipped-table
rows that have been moved out of the root files to keep them under the size
budget (~80 KB for CHANGELOG.md, ~40 KB for ROADMAP.md).

## CHANGELOG archive

| File | Versions |
|---|---|
| [`CHANGELOG-0.1-to-0.30.md`](CHANGELOG-0.1-to-0.30.md) | v0.1.0 – v0.30.0 |
| [`CHANGELOG-0.31-to-0.40.md`](CHANGELOG-0.31-to-0.40.md) | v0.31.0 – v0.40.0 |
| [`CHANGELOG-0.41-to-0.49.md`](CHANGELOG-0.41-to-0.49.md) | v0.41.0 – v0.49.0 |
| [`CHANGELOG-0.50-to-0.59.md`](CHANGELOG-0.50-to-0.59.md) | v0.50.0 – v0.59.0 |
| [`CHANGELOG-0.60-to-0.69.md`](CHANGELOG-0.60-to-0.69.md) | v0.60.0 – v0.69.0 |
| [`CHANGELOG-0.70-to-0.79.md`](CHANGELOG-0.70-to-0.79.md) | v0.70.0 – v0.79.7 |
| [`CHANGELOG-0.80-to-0.84.md`](CHANGELOG-0.80-to-0.84.md) | v0.80.0 – v0.84.3 |
| [`CHANGELOG-0.85-to-0.87.md`](CHANGELOG-0.85-to-0.87.md) | v0.85.0 – v0.87.1 |
| [`CHANGELOG-0.88-to-0.88.md`](CHANGELOG-0.88-to-0.88.md) | v0.88.0 – v0.88.1 |
| [`CHANGELOG-0.89-to-0.89.md`](CHANGELOG-0.89-to-0.89.md) | v0.89.0 – v0.89.5 |
| [`CHANGELOG-0.90-to-0.91.md`](CHANGELOG-0.90-to-0.91.md) | v0.90.0 – v0.91.2 |
| [`CHANGELOG-0.92-to-0.92.md`](CHANGELOG-0.92-to-0.92.md) | v0.92.0 – v0.92.7 |
| [`CHANGELOG-0.93-to-0.101.md`](CHANGELOG-0.93-to-0.101.md) | v0.93 – v0.101 |
| [`CHANGELOG-0.102-to-0.106.md`](CHANGELOG-0.102-to-0.106.md) | v0.102 – v0.106 |

Current releases (**v0.107.0 and newer**) are in the root
[`CHANGELOG.md`](../../CHANGELOG.md).

The first file is irregular: it also contains 0.31.0, has two entries for
0.18.0 and an old `[Unreleased]` section, and its earliest entry is 0.2.1.

## ROADMAP shipped-table archive

| File | Versions |
|---|---|
| [`ROADMAP-shipped-0.31-to-0.52.md`](ROADMAP-shipped-0.31-to-0.52.md) | v0.31.0 – v0.52.1 (full narrative) |
| [`ROADMAP-shipped-0.53-to-0.110.md`](ROADMAP-shipped-0.53-to-0.110.md) | v0.53.0 – v0.110.0 (table rows + prose log, still-live rows/items left in root) |
| [`ROADMAP-planned-to-0.111.md`](ROADMAP-planned-to-0.111.md) | The complete file after 0.111.0, before it was condensed |

The root [`ROADMAP.md`](../../ROADMAP.md) contains only what is open.

## Rules

[RFC 028](../../rfcs/done/028-changelog-roadmap-volume-policy.md) introduced
this archive.

- `CHANGELOG.md` may have 80 KB and `ROADMAP.md` 40 KB.
  `scripts/drift-scan.sh` fails above that.
- When the changelog is too large, run
  `scripts/changelog-archive-split.sh <newest version to archive>`. Archive
  enough to last for several releases. Afterwards compare the moved text with
  the original; it must be identical.
- Archive files are history. Do not correct what they say. Only links may be
  repaired.
- Names: `CHANGELOG-<from>-to-<to>.md` and `ROADMAP-…-<to>.md`.
