import json

from app.core.enums import LogCategory
from app.core.logging_setup import get_logger, setup_logging
from app.core.redact import Redactor


def test_redactor_patterns():
    r = Redactor(["my-literal-secret-xyz"])
    text = ("token=abc123 Authorization: Bearer eyJhbGciOi.payload AIza" + "A" * 35
            + " my-literal-secret-xyz https://x/?key=zzz")
    out = r.text(text)
    for leaked in ("abc123", "eyJhbGciOi", "AIza" + "A" * 35, "my-literal-secret-xyz", "key=zzz"):
        assert leaked not in out
    assert r.value({"authorization": "x", "nested": {"api_key": "y"}}) == {
        "authorization": "[REDACTED]", "nested": {"api_key": "[REDACTED]"}}


def test_eight_category_files_json(tmp_path):
    setup_logging(tmp_path, "DEBUG", max_bytes=1024 * 1024, backup_count=5, secrets=["secret-value-123"],
                  console=False)
    for cat in LogCategory:
        get_logger(cat).info("evt", detail="secret-value-123 visible?")
    files = sorted(p.name for p in tmp_path.glob("*.log"))
    assert files == sorted(f"{c.value}.log" for c in LogCategory) and len(files) == 8
    line = json.loads((tmp_path / "ai.log").read_text().splitlines()[0])
    assert line["category"] == "ai" and "secret-value-123" not in line["detail"]
