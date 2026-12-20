from __future__ import annotations

import argparse
import json

from dataclasses import asdict
from pathlib import Path

from app.db.session import SessionLocal
from app.services.gis_import import (
    import_candidate_dataset,
    parse_json,
)


def main() -> None:

    parser = argparse.ArgumentParser(
        description="Import candidate GIS data into test DB"
    )

    parser.add_argument(
        "--manifest",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--geojson",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--index",
        required=True,
        type=Path,
    )

    args = parser.parse_args()

    manifest = parse_json(
        args.manifest.read_bytes()
    )

    with SessionLocal() as db:

        result = import_candidate_dataset(
            db,
            manifest=manifest,
            geojson_raw=args.geojson.read_bytes(),
            index_raw=args.index.read_bytes(),
        )

    print(json.dumps(
        asdict(result),
        indent=2,
    ))

    print("GIS IMPORT SUCCESS")


if __name__ == "__main__":
    main()
