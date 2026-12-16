"""Create a local offline demonstration archive using an explicit file allow-list."""
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED


def package(destination):
    files = [Path(path) for path in [
        "README.md", "requirements.txt", "pyproject.toml", ".env.example",
        "lab/Dockerfile", "lab/docker-compose.yml", "lab/target_service.py", "lab/README.md",
        "reports/development_models.json", "reports/aggregate-challengers.json",
        "reports/isolated-simulation.json", "reports/isolated-simulation-acceptance.json",
        "reports/isolated-lab-traffic.json", "reports/checks-latest.log",
    ]]
    for pattern in ("src/aayvir/dashboard/report.html", "src/aayvir/**/*.py", "tests/**/*.py", "tests/fixtures/data/*.csv",
                    "scripts/*.py", "scripts/start_lab.ps1", "config/*.yaml",
                    "config/scenario_profiles.json", "docs/*.md"):
        files.extend(Path(".").glob(pattern))
    data = json.loads(Path("config/scenario_profiles.json").read_text())
    for family in data["families"]:
        root = Path("models/registry") / family / data["version"]
        files.extend([root / "metadata.json", root / "pipeline.joblib"])
    destination.parent.mkdir(exist_ok=True)
    manifest = {}
    with ZipFile(destination, "x", compression=ZIP_DEFLATED) as archive:
        for path in sorted(set(files)):
            if path.is_symlink() or not path.resolve().is_relative_to(Path.cwd()):
                raise ValueError(f"Unexpected path {path}")
            body = path.read_bytes()
            name = path.as_posix()
            manifest[name] = sha256(body).hexdigest()
            archive.writestr(name, body)
        archive.writestr("SHA256.json", json.dumps(manifest, indent=2))
    with ZipFile(destination) as archive:
        assert archive.testzip() is None
    print(destination, len(manifest), "files")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    package(parser.parse_args().destination)
