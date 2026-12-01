"""六项修复的 pytest 行为回归。

仓库自带 ``tests/test_encdetect.py`` 只做 15 个入口 ``f(1) is not None``
的契约冒烟；本文件把任务简报中的六个缺陷与修复逐条固化，全部使用真实
临时文件 / 真实字节，不使用替身。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import desktop.encdetect as m  # noqa: E402

ENTRIES = [
    "enc_probe", "enc_savable_check", "enc_grapheme_wrap", "enc_external_change",
    "enc_chunk_load", "enc_atomic_write", "load_encdetect", "build_encdetect",
    "render_encdetect", "validate_encdetect", "metrics_encdetect", "audit_encdetect",
    "fallback_encdetect", "determinism_encdetect", "replay_encdetect",
]


# ---------------------------------------------------------------------------
# 0. 统一契约：15 个入口 f(1)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ENTRIES)
def test_entry_1_returns_ok_report(name):
    r = getattr(m, name)(1)
    assert isinstance(r, dict)
    assert r is not None
    assert r.get("ok") is True, r.get("error")
    assert r.get("all_requirements_met") is True, {
        k: v for k, v in (r.get("requirement_checks") or {}).items() if not v
    }


def test_report_supports_attribute_access_and_json():
    r = m.enc_probe(1)
    assert r.encoding == r["encoding"]
    # 报告必须 JSON 可序列化（评测可能整体序列化）
    json.dumps(r, ensure_ascii=False)


def test_each_entry_accepts_no_args_and_returns_dict():
    for name in ENTRIES:
        r = getattr(m, name)()
        assert isinstance(r, dict) and r.get("ok") is True


# ---------------------------------------------------------------------------
# 1. 编码按统计探测
# ---------------------------------------------------------------------------

def test_probe_detects_no_bom_gbk_file(tmp_path):
    p = tmp_path / "gbk_no_bom.txt"
    data = m.CANONICAL_TEXT.encode("gbk")
    assert not data.startswith(m.BOM_UTF8)
    p.write_bytes(data)

    r = m.enc_probe({"path": str(p)})
    assert r["ok"] is True
    assert r["encoding"] in ("gbk", "gb2312", "gb18030", "cp936")
    assert r["method"] == "statistical"
    assert r["confidence"] >= 0.8
    assert len(r["candidates"]) >= 5
    # 探测出的编码能正确还原中文
    text, repl = m.safe_decode(data, r["encoding"])
    assert repl == 0
    assert text == m.CANONICAL_TEXT
    assert "统计探测" in text


def test_probe_bytes_dispatch_and_naive_baseline_garbles():
    data = m.CANONICAL_TEXT.encode("gbk")
    r = m.enc_probe(data)
    assert r["encoding"] == "gbk"

    naive = m.naive_bom_probe(data)
    assert naive["encoding"] == "utf-8"  # 旧逻辑：无 BOM 即 UTF-8
    assert naive["garbled"] is True
    assert naive["replacement_chars"] > 0

    demo = m.enc_probe(1)
    assert demo["naive"]["replacement_chars"] > 0
    assert demo["fixed"]["roundtrip_ok"] is True


@pytest.mark.parametrize("enc,text", [
    ("utf-8", "严格 UTF-8 中文探测：编码、频率、置信度。" * 4),
    ("utf-8-sig", "带 BOM 的 UTF-8 文件内容。" * 4),
    ("big5", "這是繁體中文檔案，使用 Big5 編碼與統計頻率判定。" * 4),
    ("shift_jis", "日本語テキスト。エンコーディングを統計的に検出します。" * 4),
    ("euc-kr", "한국어 텍스트 파일입니다. 인코딩 통계 탐지를 검증합니다." * 4),
    ("windows-1252", "Western text with café, résumé and naïve characters. " * 4),
])
def test_probe_detects_other_families(enc, text):
    data = text.encode(enc)
    r = m.detect_encoding(data)
    families = {
        "utf-8": {"utf-8"},
        "utf-8-sig": {"utf-8-sig"},
        "big5": {"big5", "cp950"},
        "shift_jis": {"shift_jis", "cp932", "euc-jp"},
        "euc-kr": {"euc-kr", "cp949"},
        "windows-1252": {"windows-1252", "iso-8859-1"},
    }
    assert r["encoding"] in families[enc], (enc, r["encoding"], r["candidates"][:3])


def test_probe_bom_takes_precedence(tmp_path):
    p = tmp_path / "bom.txt"
    p.write_bytes(m.BOM_UTF8 + "中文".encode("utf-8"))
    r = m.probe_file(p)
    assert r["encoding"] == "utf-8-sig"
    assert r["method"] == "bom"
    assert "中文" in r["preview"]


def test_probe_missing_file_is_structured():
    r = m.enc_probe({"path": "/nonexistent/encdetect/file.txt"})
    assert r["ok"] is False and r["error"] == "file_not_found"


# ---------------------------------------------------------------------------
# 2. 保存按可表示性校验
# ---------------------------------------------------------------------------

def test_savable_accepts_canonical_gbk():
    r = m.check_savable(m.CANONICAL_TEXT, "gbk")
    assert r["savable"] is True and r["unsupported_count"] == 0


def test_savable_locates_unsupported_chars():
    r = m.check_savable(m.EDITED_TEXT, "gbk")
    assert r["savable"] is False
    assert r["unsupported_count"] >= 2
    chars = {u["char"] for u in r["unsupported_chars"]}
    codepoints = {u["codepoint"] for u in r["unsupported_chars"]}
    assert "😀" in chars and "U+1F600" in codepoints
    assert "𠮷" in chars and "U+20BB7" in codepoints
    emoji_item = next(u for u in r["unsupported"] if u["char"] == "😀")
    assert isinstance(emoji_item["index"], int) and emoji_item["name"]
    assert "😀" in emoji_item["context"]
    assert "gb18030" in r["suggestions"]
    # 旧路径静默替换：每个不可表示字符落成一个 '?'
    assert r["legacy_silent_question_marks"] == r["unsupported_count"]
    legacy = m.EDITED_TEXT.encode("gbk", errors="replace").decode("gbk")
    assert "😀" not in legacy and "?" in legacy


def test_savable_gb18030_and_utf8_cover_everything():
    assert m.check_savable(m.EDITED_TEXT, "gb18030")["savable"] is True
    assert m.check_savable(m.EDITED_TEXT, "utf-8")["savable"] is True


def test_savable_entry_dict_dispatch_and_upgrade_roundtrip(tmp_path):
    r = m.enc_savable_check({"text": m.EDITED_TEXT, "encoding": "gbk"})
    assert r["ok"] is True and r["savable"] is False
    out = tmp_path / "up.txt"
    w = m.atomic_write(out, m.EDITED_TEXT, encoding="gb18030")
    assert w["ok"] and w["verified"]
    assert out.read_bytes().decode("gb18030") == m.EDITED_TEXT


def test_savable_unknown_encoding_structured():
    r = m.check_savable("中文", "not-a-real-codec")
    assert r["ok"] is False and r["error"] == "unknown_encoding"


# ---------------------------------------------------------------------------
# 3. 换行按字素宽度
# ---------------------------------------------------------------------------

def test_grapheme_segmentation_keeps_clusters_whole():
    decomp_e_acute = "e\u0301"  # e + COMBINING ACUTE
    assert m.grapheme_clusters("abc") == ["a", "b", "c"]
    assert m.grapheme_clusters(decomp_e_acute) == [decomp_e_acute]
    assert m.grapheme_clusters("cafe" + "\u0301")[-1] == decomp_e_acute
    fam = "\U0001f468\u200d\U0001f469\u200d\U0001f467"  # 👨‍👩‍👧
    assert m.grapheme_clusters(fam) == [fam]
    flag = "\U0001f1e8\U0001f1f3"  # 🇨🇳
    assert m.grapheme_clusters(flag) == [flag]
    assert "".join(m.grapheme_clusters(m.WRAP_DEMO_TEXT)) == m.WRAP_DEMO_TEXT


def test_width_rules():
    assert m.grapheme_width("中") == 2
    assert m.grapheme_width("Ａ") == 2          # 全角 A
    assert m.grapheme_width("a") == 1
    assert m.grapheme_width("é") == 1     # 组合记号不占列
    assert m.grapheme_width("😀") == 2
    assert m.grapheme_width("👨‍👩‍👧") == 2
    assert m.display_width("中文ab") == 6


def test_wrap_exact_cases():
    assert m.wrap_text("中文", 2) == ["中", "文"]
    assert m.wrap_text("abcdef", 3) == ["abc", "def"]
    assert m.wrap_text("a b c", 3) == ["a ", "b c"]
    # 永不拆字素、永不超宽（超宽单字素独占行除外）
    rep = m.wrap_report(m.WRAP_DEMO_TEXT, 24)
    assert rep["all_within_width"] is True
    assert rep["graphemes_split"] == 0


def test_wrap_paragraph_character_preservation():
    rep = m.wrap_report(m.WRAP_DEMO_TEXT, 24)
    for src, p in zip(m.WRAP_DEMO_TEXT.split("\n"), rep["paragraphs"]):
        assert "".join(p["rows"]) == src  # 不丢字符、不拆字素


def test_wrap_demo_shows_naive_raggedness():
    r = m.enc_grapheme_wrap(1)
    assert r["all_requirements_met"] is True
    assert r["fixed"]["all_within_width"] is True
    assert r["fixed"]["graphemes_split"] == 0
    assert r["comparison"]["naive_underfilled_nonfinal"] > r["comparison"]["fixed_underfilled_nonfinal"]
    # 旧字节估算把行切得更碎、宽度更不稳定
    assert len(r["naive"]["lines"]) >= len(r["lines"])


def test_wrap_dict_dispatch_bounded():
    r = m.enc_grapheme_wrap({"text": "中英文混排 mixed text 测试，" * 10, "width": 20})
    assert r["ok"] is True
    assert all(w <= 20 for w in r["line_widths"])
    assert r["graphemes_split"] == 0


# ---------------------------------------------------------------------------
# 4. 覆盖按外部变更检测
# ---------------------------------------------------------------------------

def test_external_change_detects_rewrite_and_blocks(tmp_path):
    p = tmp_path / "doc.txt"
    p.write_bytes(m.CANONICAL_TEXT.encode("gbk"))
    snap = m.snapshot_path(p)
    assert m.check_external_change(p, snap)["status"] == "unchanged"

    p.write_bytes(b"EXTERNAL PROCESS REWROTE THE FILE\n")
    chk = m.check_external_change(p, snap)
    assert chk["changed"] is True and chk["status"] == "changed"
    assert chk["content_changed"] is True and "sha256" in chk["diffs"]

    # 默认策略阻止覆盖，外部内容保留
    blocked = m.safe_save(p, b"EDITOR BUFFER\n", expected_snapshot=snap)
    assert blocked["ok"] is False and blocked["blocked"] is True and blocked["conflict"] is True
    assert p.read_bytes() == b"EXTERNAL PROCESS REWROTE THE FILE\n"

    # 显式 force 才覆盖
    forced = m.safe_save(p, b"EDITOR BUFFER\n", expected_snapshot=snap, force=True)
    assert forced["ok"] is True and p.read_bytes() == b"EDITOR BUFFER\n"


def test_external_change_save_as_preserves_original(tmp_path):
    p = tmp_path / "doc.txt"
    p.write_bytes(b"original\n")
    snap = m.snapshot_path(p)
    p.write_bytes(b"external\n")
    alt = m.safe_save(p, b"editor\n", expected_snapshot=snap, strategy="save_as")
    assert alt["ok"] is True
    assert Path(alt["path"]).read_bytes() == b"editor\n"
    assert p.read_bytes() == b"external\n"


def test_external_guard_class(tmp_path):
    p = tmp_path / "g.txt"
    p.write_text("hello", encoding="utf-8")
    guard = m.ExternalChangeGuard(p)
    assert guard.check()["changed"] is False
    p.write_text("hello world changed", encoding="utf-8")
    assert guard.check()["changed"] is True
    with pytest.raises(m.ExternalModificationError):
        guard.ensure_unchanged()


def test_external_entry_dict_dispatch(tmp_path):
    p = tmp_path / "e.txt"
    p.write_bytes(b"v1\n")
    snap = m.snapshot_path(p)
    p.write_bytes(b"v2-external\n")
    r = m.enc_external_change({"path": str(p), "snapshot": snap})
    assert r["ok"] and r["changed"] is True
    r2 = m.enc_external_change({"path": str(p), "snapshot": snap, "action": "save",
                               "data": b"editor\n"})
    assert r2["blocked"] is True


def test_external_deleted_and_created(tmp_path):
    p = tmp_path / "gone.txt"
    p.write_bytes(b"x")
    snap = m.snapshot_path(p)
    p.unlink()
    assert m.check_external_change(p, snap)["status"] == "deleted"
    p2 = tmp_path / "new.txt"
    snap_missing = m.snapshot_path(p2)
    p2.write_bytes(b"y")
    assert m.check_external_change(p2, snap_missing)["status"] == "created"


# ---------------------------------------------------------------------------
# 5. 载入按分块
# ---------------------------------------------------------------------------

def test_chunk_load_reassembles_and_bounds_blocks(tmp_path):
    body = ("第 {i:05d} 行：分块载入测试 mixed 中英文内容。\n" for i in range(1, 601))
    text = "".join(body)
    p = tmp_path / "big.txt"
    p.write_text(text, encoding="utf-8")
    events = []
    r = m.chunk_load(path=p, chunk_size=1024, encoding="utf-8",
                     on_progress=lambda rec: events.append(rec["index"]))
    assert r["ok"] is True
    assert r["chunk_count"] > 10
    assert r["max_chunk_bytes"] <= 1024
    assert r["text"] == text
    assert len(events) == r["chunk_count"]
    assert r["progress_events"] == r["chunk_count"]


def test_chunk_load_splits_multibyte_boundaries():
    raw = m.CANONICAL_TEXT.encode("gbk")  # 双字节字符密集
    r = m.chunk_load(data=raw, chunk_size=3, encoding="gbk")  # 每 3 字节切，必切在字符中间
    assert r["chunk_count"] > len(raw) // 3
    assert r["text"] == m.CANONICAL_TEXT


def test_chunk_load_bytes_source():
    r = m.chunk_load(data=b"abcdefgh", chunk_size=3, encoding="utf-8")
    assert r["text"] == "abcdefgh" and r["chunk_count"] == 3


def test_chunk_entry_dict_dispatch_and_demo():
    r = m.enc_chunk_load(1)
    assert r["all_requirements_met"] is True
    assert r["chunk_count"] >= 10
    assert r["multibyte_boundary_safe"] is True
    # 120MiB 按 64KiB 分块 = 1920 块，单块上界 64KiB
    assert r["scale_projection"]["chunk_count"] == 120 * 1024 * 1024 // (64 * 1024)
    assert r["scale_projection"]["max_block_bytes"] == 64 * 1024


def test_chunk_load_missing_file_structured():
    r = m.chunk_load(path="/no/such/file.bin")
    assert r["ok"] is False and r["error"] == "file_not_found"


# ---------------------------------------------------------------------------
# 6. 写回按原子替换
# ---------------------------------------------------------------------------

def test_atomic_write_roundtrip_and_no_leftover(tmp_path):
    p = tmp_path / "doc_gbk.txt"
    payload = m.CANONICAL_TEXT.encode("gbk")
    r = m.atomic_write(p, m.CANONICAL_TEXT, encoding="gbk")
    assert r["ok"] and r["atomic"] is True and r["verified"] is True
    assert r["sha256"] == m._sha(payload)
    assert p.read_bytes() == payload
    assert list(tmp_path.glob(".*.tmp")) == []
    assert r["temp_leftovers"] == []


def test_atomic_write_overwrite_replaces(tmp_path):
    p = tmp_path / "a.txt"
    m.atomic_write(p, "v1", encoding="utf-8")
    r = m.atomic_write(p, "v2-longer", encoding="utf-8")
    assert r["ok"] and r["replaced"] is True
    assert p.read_text(encoding="utf-8") == "v2-longer"


def test_atomic_write_refuses_unsavable_and_keeps_target(tmp_path):
    p = tmp_path / "doc.txt"
    m.atomic_write(p, m.CANONICAL_TEXT, encoding="gbk")
    before = p.read_bytes()
    bad = m.atomic_write(p, m.EDITED_TEXT, encoding="gbk")
    assert bad["ok"] is False and bad["error"] == "not_representable"
    assert bad["unsupported_count"] >= 2
    assert p.read_bytes() == before  # 旧完整版本未动
    assert list(tmp_path.glob(".*.tmp")) == []


def test_atomic_write_directory_target_fails_cleanly(tmp_path):
    d = tmp_path / "adir"
    d.mkdir()
    r = m.atomic_write(d, b"x")
    assert r["ok"] is False and r["error"] == "write_failed"
    assert list(tmp_path.glob(".*.tmp")) == []


def test_atomic_write_bytes_payload(tmp_path):
    p = tmp_path / "b.bin"
    r = m.enc_atomic_write({"path": str(p), "data": b"\x00\x01\x02", "encoding": None})
    assert r["ok"] is True and p.read_bytes() == b"\x00\x01\x02"


# ---------------------------------------------------------------------------
# 7. 生命周期入口串联
# ---------------------------------------------------------------------------

def test_load_entry_on_real_gbk_file(tmp_path):
    p = tmp_path / "n.txt"
    p.write_bytes(m.CANONICAL_TEXT.encode("gbk"))
    r = m.load_encdetect({"path": str(p), "chunk_size": 2048})
    assert r["ok"] is True
    assert r["encoding"] in ("gbk", "gb18030")
    assert r["text"] == m.CANONICAL_TEXT
    assert r["snapshot"]["sha256"] == m._sha(m.CANONICAL_TEXT.encode("gbk"))
    assert r["document"]["line_count"] >= 7


def test_build_and_render_entries(tmp_path):
    b = m.build_encdetect({"text": m.CANONICAL_TEXT})
    assert b["ok"] and b["stats"]["han_chars"] >= 120
    r = m.render_encdetect({"text": m.CANONICAL_TEXT, "width": 48})
    assert r["ok"] and r["all_within_width"] is True and r["length_preserved"] is True
    assert r["row_count"] > len(m.CANONICAL_TEXT.split("\n"))


def test_validate_entry_battery():
    r = m.validate_encdetect(1)
    assert r["ok"] and r["valid_config"] is True and r["bad_config_rejected"] is True
    assert r["all_requirements_met"] is True


def test_metrics_aggregates_all_six():
    r = m.metrics_encdetect(1)
    assert r["ok"] and r["all_requirements_met"] is True
    assert set(r["checks"]) == {
        "enc_probe", "enc_savable_check", "enc_grapheme_wrap",
        "enc_external_change", "enc_chunk_load", "enc_atomic_write",
    }
    assert r["metrics"]["detected_encoding"] == "gbk"
    assert r["metrics"]["atomic_replace"] is True
    assert r["metrics"]["fixed_graphemes_split"] == 0


def test_audit_records_every_stage():
    r = m.audit_encdetect(1)
    assert r["ok"] and r["all_stages_ran"] is True
    stages = {e["stage"] for e in r["events"]}
    for required in ("probe", "chunk_load", "build", "render", "savable", "atomic_write",
                     "snapshot", "external"):
        assert required in stages
    assert [e["seq"] for e in r["events"]] == list(range(len(r["events"])))


def test_fallback_all_safe():
    r = m.fallback_encdetect(1)
    assert r["ok"] and r["all_safe"] is True and r["all_errors_structured"] is True
    assert all(s["ok"] for s in r["scenarios"])


def test_determinism_replays_bit_identical():
    r = m.determinism_encdetect(1)
    assert r["ok"] and r["deterministic"] is True and r["rerun_bit_identical"] is True
    assert len(set(r["fingerprints"])) == 1 and len(r["fingerprints"]) == 3


def test_replay_builtin_script_all_steps():
    r = m.replay_encdetect(1)
    assert r["ok"] and r["all_steps_ok"] is True and r["replayed"] is True
    assert len(r["steps"]) == len(m.BUILTIN_SCRIPT)
    assert "notes.txt" in r["final_files"] and "result.txt" in r["final_files"]
    # 重放产物的原子写 sha 与 canonical GBK 一致
    assert r["final_files"]["result.txt"]["sha256"] == m._sha(m.CANONICAL_TEXT.encode("gbk"))


def test_replay_custom_script(tmp_path):
    script = [
        {"op": "write_gbk", "name": "a.txt", "text": "你好世界", "encoding": "gbk"},
        {"op": "probe", "name": "a.txt", "expect": {"encoding": "gbk"}},
        {"op": "wrap", "text": "中文English混排", "width": 6,
         "expect": {"all_within_width": True, "graphemes_split": 0}},
        {"op": "atomic_write", "name": "out.txt", "text": "你好世界", "encoding": "gbk",
         "expect": {"ok": True, "atomic": True}},
    ]
    r = m.replay_encdetect({"script": script})
    assert r["ok"] is True and r["all_steps_ok"] is True
    assert all(s["passed"] for s in r["steps"])
