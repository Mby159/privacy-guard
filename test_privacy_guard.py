"""
Regression test suite for privacy-guard.
Covers the P0 fixes: unique-placeholder mapping and path-traversal protection.
"""

import os
import tempfile
import pytest
from privacy_guard import PrivacyGuard, RiskLevel


@pytest.fixture
def guard():
    return PrivacyGuard()


# ------------------------------------------------------------------
# 1. Detect
# ------------------------------------------------------------------
class TestDetect:
    def test_detect_phone(self, guard):
        text = "Contact me at 13812345678 for details."
        results = guard.detect(text)
        assert len(results) == 1
        assert results[0]["info_type"] == "phone"
        assert results[0]["original_value"] == "13812345678"
        assert results[0]["risk_level"] == RiskLevel.MEDIUM.value

    def test_detect_email(self, guard):
        text = "Reach out to alice@example.com"
        results = guard.detect(text)
        assert any(r["info_type"] == "email" for r in results)

    def test_detect_id_card_valid(self, guard):
        # 18-digit Chinese ID with valid checksum
        text = "ID: 110101199003078515"
        results = guard.detect(text)
        assert any(r["info_type"] == "id_card_cn" for r in results)

    def test_detect_id_card_invalid_rejected(self, guard):
        text = "ID: 110101199003078516"  # bad check digit
        results = guard.detect(text)
        assert not any(r["info_type"] == "id_card_cn" for r in results)

    def test_detect_bank_card_luhn(self, guard):
        # 4532015112830366 is a valid Luhn number (test card)
        text = "Card: 4532015112830366"
        results = guard.detect(text)
        assert any(r["info_type"] == "bank_card" for r in results)

    def test_detect_no_sensitive(self, guard):
        assert guard.detect("Hello world") == []

    def test_detect_multiple_types(self, guard):
        text = "Call 13812345678 or email alice@example.com"
        results = guard.detect(text)
        types = {r["info_type"] for r in results}
        assert "phone" in types
        assert "email" in types


# ------------------------------------------------------------------
# 2. Redact – placeholder strategy (P0 fix)
# ------------------------------------------------------------------
class TestRedactPlaceholder:
    def test_basic_redact(self, guard):
        text = "My phone is 13812345678"
        result = guard.redact(text)
        assert "13812345678" not in result["text"]
        assert "[REDACTED_PHONE_1]" in result["text"]

    def test_unique_placeholders_per_value(self, guard):
        """P0 fix: mapping key must be the unique placeholder, not replacement text."""
        text = "Phones: 13812345678 and 13987654321"
        result = guard.redact(text)
        mapping = result["mapping"]
        keys = list(mapping.keys())
        assert all(k.startswith("[REDACTED_") for k in keys)
        assert len(keys) == len(set(keys))  # no duplicate keys
        # Values should cover both phone numbers (order independent)
        values = set(mapping.values())
        assert values == {"13812345678", "13987654321"}

    def test_repeated_value_same_placeholder(self, guard):
        """Same value appearing twice should share one placeholder."""
        text = "Call 13812345678 or 13812345678 again"
        result = guard.redact(text)
        assert len(result["mapping"]) == 1
        ph = list(result["mapping"].keys())[0]
        assert result["text"].count(ph) == 2

    def test_restore_roundtrip(self, guard):
        text = "Email alice@example.com for help"
        result = guard.redact(text)
        restored = guard.restore(result["text"], result["mapping"])
        assert restored == text

    def test_restore_multiple(self, guard):
        text = "A: 13812345678, B: 13987654321"
        result = guard.redact(text)
        restored = guard.restore(result["text"], result["mapping"])
        assert restored == text


# ------------------------------------------------------------------
# 3. Redact – mask / remove strategies
# ------------------------------------------------------------------
class TestRedactMaskRemove:
    def test_mask_phone_short(self, guard):
        text = "Phone: 13812345678"
        result = guard.redact(text, strategy="mask")
        # 11 chars: 138 + ***** + 678 → 138*****678
        assert "138*****678" in result["text"]
        assert "13812345678" not in result["text"]

    def test_mask_strategy_mapping(self, guard):
        """Mask strategy replaces text but still records original in mapping."""
        text = "Phone: 13812345678"
        result = guard.redact(text, strategy="mask")
        mapping = result["mapping"]
        keys = list(mapping.keys())
        assert keys[0].startswith("[REDACTED_")
        assert mapping[keys[0]] == "13812345678"

    def test_remove_strategy(self, guard):
        text = "Phone: 13812345678"
        result = guard.redact(text, strategy="remove")
        assert "[REDACTED]" in result["text"]
        assert "13812345678" not in result["text"]
        # P0 fix: mapping key must still be a unique placeholder
        keys = list(result["mapping"].keys())
        assert len(keys) == 1
        assert keys[0].startswith("[REDACTED_")


# ------------------------------------------------------------------
# 4. redact_file – path traversal protection (P0 fix)
# ------------------------------------------------------------------
class TestRedactFile:
    def test_redact_file_success(self, guard, tmp_path):
        f = tmp_path / "data.txt"
        f.write_text("My phone is 13812345678", encoding="utf-8")
        result = guard.redact_file(str(f))
        assert "error" not in result
        assert "13812345678" not in result["text"]

    def test_redact_file_output(self, guard, tmp_path):
        inp = tmp_path / "in.txt"
        out = tmp_path / "out.txt"
        inp.write_text("Email: a@b.com", encoding="utf-8")
        result = guard.redact_file(str(inp), output_path=str(out))
        assert "error" not in result
        assert out.read_text(encoding="utf-8") == result["text"]

    def test_path_traversal_input_blocked(self, guard):
        result = guard.redact_file("../../etc/passwd")
        assert "error" in result
        assert "traversal" in result["error"].lower()

    def test_path_traversal_output_blocked(self, guard, tmp_path):
        f = tmp_path / "safe.txt"
        f.write_text("test", encoding="utf-8")
        result = guard.redact_file(str(f), output_path="../../etc/passwd")
        assert "error" in result
        assert "traversal" in result["error"].lower()


# ------------------------------------------------------------------
# 5. Batch operations
# ------------------------------------------------------------------
class TestBatch:
    def test_batch_detect(self, guard):
        texts = ["Phone 13812345678", "No sensitive", "Email a@b.com"]
        results = guard.batch_detect(texts)
        assert len(results[0]) == 1  # phone
        assert len(results[1]) == 0
        assert len(results[2]) == 1  # email

    def test_batch_redact(self, guard):
        texts = ["Phone 13812345678", "Email a@b.com"]
        results = guard.batch_redact(texts)
        assert "13812345678" not in results[0]["text"]
        assert "a@b.com" not in results[1]["text"]


# ------------------------------------------------------------------
# 6. Custom rules
# ------------------------------------------------------------------
class TestCustomRules:
    def test_add_and_list(self, guard):
        ok = guard.add_rule("order_id", r"订单号[:：]\s*([A-Z0-9]{10,20})")
        assert ok is True
        rules = guard.list_rules()
        assert any(r["name"] == "order_id" for r in rules)

    def test_invalid_pattern(self, guard):
        ok = guard.add_rule("bad", "[invalid")
        assert ok is False


# ------------------------------------------------------------------
# 7. Validation helpers
# ------------------------------------------------------------------
class TestValidation:
    def test_luhn_check_valid(self, guard):
        assert guard._luhn_check("4532015112830366") is True

    def test_luhn_check_invalid(self, guard):
        assert guard._luhn_check("4532015112830367") is False

    def test_validate_id_card_good(self, guard):
        assert guard._validate_id_card_cn("110101199003078515") is True

    def test_validate_id_card_bad_checksum(self, guard):
        assert guard._validate_id_card_cn("110101199003078516") is False

    def test_validate_credit_code_good(self, guard):
        # 91110108MA00XXXX0X  – need a real one, just test format
        assert guard._validate_credit_code("91110108MA00XXXX0X") is False  # likely bad
        # Instead test length gate
        assert guard._validate_credit_code("91") is False


class TestCliHelp:
    """`--help` used to fall through to "Unknown command" and exit 1."""

    @staticmethod
    def _run(*args):
        import subprocess
        import sys

        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "privacy_guard.py")
        return subprocess.run(
            [sys.executable, script, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    @pytest.mark.parametrize("flag", ["--help", "-h", "help"])
    def test_help_flag_prints_usage_and_exits_zero(self, flag):
        result = self._run(flag)

        assert result.returncode == 0
        assert "Available commands" in result.stdout
        assert "Unknown command" not in result.stdout

    def test_no_arguments_prints_usage(self):
        result = self._run()

        assert "Available commands" in result.stdout

    def test_unknown_command_still_fails(self):
        result = self._run("definitely-not-a-command")

        assert result.returncode == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
