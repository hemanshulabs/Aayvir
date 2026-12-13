"""Download packaged AAYVIR development model artifacts if missing."""

from aayvir.ml.bundle import ensure_model_bundle


def main() -> int:
    ready = ensure_model_bundle()
    print("Model artifacts ready." if ready else "Model artifacts remain incomplete.")
    return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
