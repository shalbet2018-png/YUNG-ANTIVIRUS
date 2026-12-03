import io
import zipfile

import pytest

from yungav.config import Settings
from yungav.scanner import Engine
from yungav.signatures import ClamAV, HashDB
from yungav.yara_engine import YaraEngine, rule_severity

yara = pytest.importorskip("yara")

RULE = """
rule YUNG_Test_Family : FILE {
  meta:
    description = "Test family marker"
    score = 80
  strings:
    $a = "yung-test-malware-marker"
  condition:
    $a
}
"""


def make_engine(tmp_path, rules=RULE):
    folder = tmp_path / "yara"
    (folder / "custom").mkdir(parents=True)
    (folder / "custom" / "test.yar").write_text(rules)
    return YaraEngine(folder)


def test_custom_rule_detects_file(tmp_path):
    y = make_engine(tmp_path)
    assert y.active and y.rule_count == 1
    bad = tmp_path / "payload.bin"
    bad.write_bytes(b"\x00junk yung-test-malware-marker junk")
    e = Engine(Settings(), HashDB(), ClamAV(), y)
    d = e.scan_file(bad)
    assert d[0].name == "YARA.YUNG_Test_Family" and d[0].engine == "yara"
    assert d[0].severity == "high" and "Test family marker" in d[0].detail
    clean = tmp_path / "clean.bin"
    clean.write_bytes(b"nothing here")
    assert e.scan_file(clean) == []


def test_yara_can_be_switched_off(tmp_path):
    y = make_engine(tmp_path)
    bad = tmp_path / "payload.bin"
    bad.write_bytes(b"yung-test-malware-marker")
    s = Settings()
    s.update({"yara_enabled": False})
    assert Engine(s, HashDB(), ClamAV(), y).scan_file(bad) == []


def test_broken_custom_rule_does_not_crash(tmp_path):
    y = make_engine(tmp_path, "rule broken { condition: nope }")
    assert not y.active and y.error


def test_compiled_cache_reused(tmp_path):
    make_engine(tmp_path)
    assert (tmp_path / "yara" / "rules.yarc").exists()
    y2 = YaraEngine(tmp_path / "yara")
    assert y2.active and y2.rule_count == 1


def test_severity_mapping():
    assert rule_severity("ELASTIC_Windows_Ransomware_Lockbit_1", 85) == "critical"
    assert rule_severity("SIGNATURE_BASE_APT_Backdoor_X", 75) == "high"
    assert rule_severity("SIGNATURE_BASE_HKTL_Mimikatz", 75) == "low"
    assert rule_severity("SIGNATURE_BASE_SUSP_Packed", 80) == "medium"
    assert rule_severity("Some_Rule", 60) == "medium"


def test_update_from_package(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("packages/core/yara-rules-core.yar", RULE)
    pkg = tmp_path / "core.zip"
    pkg.write_bytes(buf.getvalue())
    y = YaraEngine(tmp_path / "yara")
    assert not y.active
    msg = y.update(pkg.as_uri())
    assert y.active and y.rule_count == 1 and "1 rules" in msg
    assert "already current" in y.update(pkg.as_uri())


def test_update_rejects_rules_that_dont_compile(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("rules.yar", "rule broken { condition: nope }")
    pkg = tmp_path / "bad.zip"
    pkg.write_bytes(buf.getvalue())
    y = YaraEngine(tmp_path / "yara")
    with pytest.raises(ValueError):
        y.update(pkg.as_uri())
    assert not (tmp_path / "yara" / "yara-forge-core.yar").exists()
