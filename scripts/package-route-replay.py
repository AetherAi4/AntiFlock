"""Build or verify the single-file download linked from the README."""
import argparse
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

demo = Path(__file__).resolve().parents[1] / "assets" / "demo" / "route-recovery.html"
archive = demo.with_suffix(".zip")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    output = BytesIO()
    entry = ZipInfo(demo.name, date_time=(1980, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    with ZipFile(output, "w", ZIP_STORED) as package:
        package.writestr(entry, demo.read_bytes())
    if args.check:
        if archive.read_bytes() != output.getvalue():
            raise SystemExit("Rebuild the download with python scripts/package-route-replay.py")
    else:
        archive.write_bytes(output.getvalue())
