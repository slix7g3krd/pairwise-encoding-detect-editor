"""六项修复的端到端行为自检（不依赖 pytest，不替换仓库契约测试）。

运行：
    python3 verify_behaviors.py
    python3 -I verify_behaviors.py   # 隔离模式亦可（脚本自行把仓库根加入 sys.path）

覆盖任务简报的六个缺陷与修复：
  1. 编码按统计探测：无 BOM 的 GBK 文件被统计判定为 gbk（置信度高），
     旧的“无 BOM 即 UTF-8”路径产生大量替换符；UTF-8/BOM/Big5/Shift-JIS/
     EUC-KR/CP1252 均能落对候选族。
  2. 保存按可表示性校验：GBK 拒绝 😀/𠮷 并定位码位；旧 replace 路径静默
     落 '?'；gb18030/utf-8 可表示全部字符且升级回写逐字一致。
  3. 换行按字素宽度：CJK=2/ASCII=1/组合记号=0；组合序列与 ZWJ emoji、国旗
     不被拆开；固定宽度下不超宽；旧字节估算法明显更碎、更参差。
  4. 覆盖按外部变更检测：外部改写被 sha256/mtime/size 快照比对发现；默认
     阻止覆盖且外部内容保留；force 才覆盖；save_as 两全；删除/创建可判。
  5. 载入按分块：真实大文件分块重组逐字一致；3 字节小块切 GBK 双字节边界
     仍正确；进度回调数=块数；单块有上界；120MiB 投影为 1920 个 64KiB 块。
  6. 写回按原子替换：同目录临时文件 + fsync + os.replace；sha/回读一致；
     无临时残留；不可表示字符写前拦截且旧目标不动；目录目标结构化失败并清理。
  另有 15 入口契约、九个生命周期串联、确定性三次重放指纹一致、自定义脚本重放。
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import desktop.encdetect as m  # noqa: E402

failures: list[str] = []
checks_run = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks_run
    checks_run += 1
    status = "PASS" if cond else "FAIL"
    if not cond:
        failures.append(f"{name} {detail}")
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))


def section(title: str) -> None:
    print(f"\n=== {title} ===")


ENTRIES = [
    "enc_probe", "enc_savable_check", "enc_grapheme_wrap", "enc_external_change",
    "enc_chunk_load", "enc_atomic_write", "load_encdetect", "build_encdetect",
    "render_encdetect", "validate_encdetect", "metrics_encdetect", "audit_encdetect",
    "fallback_encdetect", "determinism_encdetect", "replay_encdetect",
]

# ---------------------------------------------------------------------------
section("0. 15 个入口 f(1) 契约")
reports = {}
for name in ENTRIES:
    try:
        r = getattr(m, name)(1)
    except Exception as exc:  # noqa: BLE001
        check(f"{name}(1) 不抛异常", False, f"{type(exc).__name__}: {exc}")
        continue
    reports[name] = r
    check(f"{name}(1) 返回非 None dict", isinstance(r, dict) and r is not None)
    check(f"{name}(1) ok=True", r.get("ok") is True, str(r.get("error", "")))
    check(f"{name}(1) 六项/流水线自检全过", r.get("all_requirements_met") is True,
          str({k: v for k, v in (r.get("requirement_checks") or {}).items() if not v}))
    try:
        json.dumps(r, ensure_ascii=False)
        json_ok = True
    except TypeError as exc:  # pragma: no cover
        json_ok = False
        json_err = str(exc)
    else:
        json_err = ""
    check(f"{name}(1) 报告可 JSON 序列化", json_ok, json_err)

check("Report 支持属性访问", reports["enc_probe"].encoding == reports["enc_probe"]["encoding"])

# ---------------------------------------------------------------------------
section("1. 编码按统计探测")
with tempfile.TemporaryDirectory(prefix="encdetect-verify-") as td:
    td = Path(td)
    gbk_path = td / "no_bom_gbk.txt"
    gbk_data = m.CANONICAL_TEXT.encode("gbk")
    gbk_path.write_bytes(gbk_data)

    det = m.detect_encoding(gbk_data)
    check("无 BOM GBK 统计判定为 gbk 族",
          det["encoding"] in ("gbk", "gb2312", "gb18030", "cp936"),
          f"encoding={det['encoding']} conf={det['confidence']} method={det['method']}")
    check("GBK 探测置信度 >= 0.8", det["confidence"] >= 0.8, f"conf={det['confidence']}")
    check("候选榜 >= 5 个且含 gbk/gb18030/big5",
          len(det["candidates"]) >= 5 and {"gbk", "gb18030", "big5"} <= {c["encoding"] for c in det["candidates"]})
    text, repl = m.safe_decode(gbk_data, det["encoding"])
    check("探测编码逐字还原中文且无替换", text == m.CANONICAL_TEXT and repl == 0)

    naive = m.naive_bom_probe(gbk_data)
    check("旧 BOM 逻辑误判 UTF-8", naive["encoding"] == "utf-8")
    check("旧路径产生大量替换符（中文变问号/乱码）", naive["replacement_chars"] > 10,
          f"replacement_chars={naive['replacement_chars']}")

    via_entry = m.enc_probe({"path": str(gbk_path)})
    check("enc_probe(dict path) 走真实文件", via_entry["encoding"] == det["encoding"])

    # 其它编码族
    fam_cases = [
        ("utf-8", "严格 UTF-8 中文统计探测内容。" * 5, {"utf-8"}),
        ("utf-8-sig", "带 BOM 的 UTF-8。" * 5, {"utf-8-sig"}),
        ("big5", "這是繁體中文檔案，使用 Big5 編碼與統計頻率。" * 5, {"big5", "cp950"}),
        ("shift_jis", "日本語テキストのエンコーディングを統計検出。" * 5, {"shift_jis", "cp932", "euc-jp"}),
        ("euc-kr", "한국어 텍스트 인코딩 통계 탐지와 안전 저장 검증." * 5, {"euc-kr", "cp949"}),
        ("windows-1252", "Western café résumé naïve text." * 5, {"windows-1252", "iso-8859-1"}),
    ]
    for enc, sample, allowed in fam_cases:
        d = m.detect_encoding(sample.encode(enc))
        check(f"编码族探测 {enc} -> {d['encoding']}", d["encoding"] in allowed,
              f"got={d['encoding']} conf={d['confidence']}")

# ---------------------------------------------------------------------------
section("2. 保存按可表示性校验")
base = m.check_savable(m.CANONICAL_TEXT, "gbk")
check("原始 GBK 文本全部可表示", base["savable"] is True)
bad = m.check_savable(m.EDITED_TEXT, "gbk")
check("新增 😀/𠮷 后 GBK 不可保存", bad["savable"] is False and bad["unsupported_count"] >= 2,
      f"count={bad['unsupported_count']}")
chars = {u["char"]: u for u in bad["unsupported_chars"]}
check("定位 emoji 码位 U+1F600 与名称", "😀" in chars and chars["😀"]["codepoint"] == "U+1F600"
      and chars["😀"]["name"] != "UNKNOWN")
check("定位扩展 B 汉字 U+20BB7", any(u["codepoint"] == "U+20BB7" for u in bad["unsupported_chars"]))
check("每条问题带索引与上下文", all(isinstance(u["index"], int) and u["context"] for u in bad["unsupported"]))
legacy = m.EDITED_TEXT.encode("gbk", errors="replace").decode("gbk")
check("旧静默替换路径把新字符写成 '?'", "😀" not in legacy and "?" in legacy
      and bad["legacy_silent_question_marks"] >= 2)
check("gb18030 可表示全部新字符", m.check_savable(m.EDITED_TEXT, "gb18030")["savable"] is True)
check("utf-8 可表示全部新字符", m.check_savable(m.EDITED_TEXT, "utf-8")["savable"] is True)
check("建议升级编码含 gb18030", "gb18030" in bad["suggestions"])
with tempfile.TemporaryDirectory(prefix="encdetect-save-") as td:
    up = m.atomic_write(Path(td) / "up.txt", m.EDITED_TEXT, encoding="gb18030")
    back = (Path(td) / "up.txt").read_bytes().decode("gb18030")
    check("升级 gb18030 原子回写逐字一致", up["ok"] and up["verified"] and back == m.EDITED_TEXT)
    unknown = m.check_savable("x", "no-codec-xyz")
    check("未知编码结构化报错", unknown["ok"] is False and unknown["error"] == "unknown_encoding")

# ---------------------------------------------------------------------------
section("3. 换行按字素宽度")
check("宽度规则 中=2 a=1 组合记号=0 emoji=2",
      m.grapheme_width("中") == 2 and m.grapheme_width("a") == 1
      and m.grapheme_width("é") == 1 and m.grapheme_width("😀") == 2)
check("组合尖音符是一个字素", m.grapheme_clusters("é") == ["é"])
fam = "👨‍👩‍👧"
check("ZWJ emoji 序列是一个字素", m.grapheme_clusters(fam) == [fam])
check("国旗区域指示符对是一个字素", m.grapheme_clusters("🇨🇳") == ["🇨🇳"])
check("精确换行 中文@2 -> 中/文", m.wrap_text("中文", 2) == ["中", "文"])
check("长拉丁词按字素硬断 abcdef@3", m.wrap_text("abcdef", 3) == ["abc", "def"])
wr = m.wrap_report(m.WRAP_DEMO_TEXT, 24)
check("固定宽度下所有行不超宽", wr["all_within_width"] is True, str(wr["line_widths"]))
check("换行不拆任何字素", wr["graphemes_split"] == 0)
for src, p in zip(m.WRAP_DEMO_TEXT.split("\n"), wr["paragraphs"]):
    check(f"逐段字符保持（{src[:12]}…）", "".join(p["rows"]) == src)
demo_wrap = reports["enc_grapheme_wrap"]
check("对照实验：旧字节估算法欠填行更多",
      demo_wrap["comparison"]["naive_underfilled_nonfinal"]
      > demo_wrap["comparison"]["fixed_underfilled_nonfinal"],
      f"fixed={demo_wrap['comparison']['fixed_underfilled_nonfinal']} "
      f"naive={demo_wrap['comparison']['naive_underfilled_nonfinal']}")
dw = m.enc_grapheme_wrap({"text": "中英文混排 mixed text 测试内容。" * 8, "width": 20})
check("dict 换行入口行宽全部 <= 20 且不拆字素",
      dw["ok"] and all(w <= 20 for w in dw["line_widths"]) and dw["graphemes_split"] == 0)

# ---------------------------------------------------------------------------
section("4. 覆盖按外部变更检测")
with tempfile.TemporaryDirectory(prefix="encdetect-ext-") as td:
    td = Path(td)
    p = td / "doc.txt"
    p.write_bytes(m.CANONICAL_TEXT.encode("gbk"))
    snap = m.snapshot_path(p)
    check("刚快照时状态 unchanged", m.check_external_change(p, snap)["status"] == "unchanged")
    p.write_bytes(b"EXTERNAL-PROCESS-MODIFIED-CONTENT\n")
    chk = m.check_external_change(p, snap)
    check("外部改写被发现（changed + sha256 diff）",
          chk["changed"] and chk["content_changed"] and "sha256" in chk["diffs"],
          str(list(chk["diffs"])))
    blocked = m.safe_save(p, b"EDITOR-BUFFER\n", expected_snapshot=snap)
    check("保存被阻止（blocked/conflict）", blocked["ok"] is False and blocked["blocked"] is True)
    check("阻止后外部内容原样保留", p.read_bytes() == b"EXTERNAL-PROCESS-MODIFIED-CONTENT\n")
    forced = m.safe_save(p, b"EDITOR-BUFFER\n", expected_snapshot=snap, force=True)
    check("显式 force 后覆盖成功", forced["ok"] and p.read_bytes() == b"EDITOR-BUFFER\n")

    p2 = td / "doc2.txt"
    p2.write_bytes(b"original\n")
    s2 = m.snapshot_path(p2)
    p2.write_bytes(b"external\n")
    alt = m.safe_save(p2, b"editor\n", expected_snapshot=s2, strategy="save_as")
    check("save_as 另存成功", alt["ok"] and Path(alt["path"]).read_bytes() == b"editor\n")
    check("save_as 后原外部文件不动", p2.read_bytes() == b"external\n")

    guard = m.ExternalChangeGuard(td / "guard.txt")
    (td / "guard.txt").write_text("a", encoding="utf-8")
    guard2 = m.ExternalChangeGuard(td / "guard.txt")
    (td / "guard.txt").write_text("a changed", encoding="utf-8")
    check("ChangeGuard 有状态检测", guard2.check()["changed"] is True)
    try:
        guard2.ensure_unchanged()
        raised = False
    except m.ExternalModificationError:
        raised = True
    check("ensure_unchanged 冲突时抛结构化异常", raised)

# ---------------------------------------------------------------------------
section("5. 载入按分块")
with tempfile.TemporaryDirectory(prefix="encdetect-chunk-") as td:
    td = Path(td)
    body = "".join(f"第 {i:05d} 行：分块载入 mixed 中英文 chunk 测试。\n" for i in range(1, 801))
    big = td / "big.txt"
    big.write_text(body, encoding="utf-8")
    events = []
    cr = m.chunk_load(path=big, chunk_size=1024, encoding="utf-8",
                      on_progress=lambda rec: events.append(rec["index"]))
    check("分块数 > 10", cr["chunk_count"] > 10, f"chunks={cr['chunk_count']}")
    check("单块字节数有上界", cr["max_chunk_bytes"] <= 1024)
    check("分块重组与原文逐字一致", cr["text"] == body)
    check("进度回调数 = 块数", len(events) == cr["chunk_count"])
    tiny = m.chunk_load(data=m.CANONICAL_TEXT.encode("gbk"), chunk_size=3, encoding="gbk")
    check("3 字节小块切 GBK 双字节边界仍正确", tiny["text"] == m.CANONICAL_TEXT)
    proj = m.demo_chunk(1)["scale_projection"]
    check("120MiB/64KiB 投影 = 1920 块且最大块 64KiB",
          proj["chunk_count"] == 1920 and proj["max_block_bytes"] == 64 * 1024)

# ---------------------------------------------------------------------------
section("6. 写回按原子替换")
with tempfile.TemporaryDirectory(prefix="encdetect-atomic-") as td:
    td = Path(td)
    t = td / "doc_gbk.txt"
    w = m.atomic_write(t, m.CANONICAL_TEXT, encoding="gbk")
    check("原子写 ok + atomic 标记 + 回读校验", w["ok"] and w["atomic"] and w["verified"])
    check("sha256/字节数正确", w["sha256"] == m._sha(m.CANONICAL_TEXT.encode("gbk"))
          and w["bytes_written"] == len(m.CANONICAL_TEXT.encode("gbk")))
    check("GBK 回读逐字一致", t.read_bytes().decode("gbk") == m.CANONICAL_TEXT)
    check("同目录无临时文件残留", list(td.glob(".*.tmp")) == [] and w["temp_leftovers"] == [])
    w2 = m.atomic_write(t, m.CANONICAL_TEXT + "第二版。\n", encoding="gbk")
    check("覆盖写 replaced=True 且内容更新", w2["ok"] and w2["replaced"] is True
          and t.read_bytes().decode("gbk") == m.CANONICAL_TEXT + "第二版。\n")
    before = t.read_bytes()
    bad = m.atomic_write(t, m.EDITED_TEXT, encoding="gbk")
    check("不可表示字符写前拦截", bad["ok"] is False and bad["error"] == "not_representable"
          and bad["unsupported_count"] >= 2)
    check("拦截后旧目标完整保留", t.read_bytes() == before)
    adir = td / "a_directory"
    adir.mkdir()
    fail = m.atomic_write(adir, b"x")
    check("目标为目录时结构化失败", fail["ok"] is False and fail["error"] == "write_failed")
    check("失败后临时文件清理干净", list(td.glob(".*.tmp")) == [])
    wr_entry = m.enc_atomic_write({"path": str(td / "entry.txt"), "text": m.CANONICAL_TEXT,
                                   "encoding": "gbk"})
    check("enc_atomic_write(dict) 入口可用", wr_entry["ok"] and (td / "entry.txt").exists())

# ---------------------------------------------------------------------------
section("7. 生命周期串联")
check("load_encdetect(1) 全过", reports["load_encdetect"]["all_requirements_met"])
check("build_encdetect(1) 全过", reports["build_encdetect"]["all_requirements_met"])
check("render_encdetect(1) 全过", reports["render_encdetect"]["all_requirements_met"])
check("validate_encdetect：好计划通过、坏配置拒绝",
      reports["validate_encdetect"]["valid_config"] is True
      and reports["validate_encdetect"]["bad_config_rejected"] is True)
check("metrics 六项全 met", reports["metrics_encdetect"]["all_requirements_met"]
      and set(reports["metrics_encdetect"]["checks"]) == {
          "enc_probe", "enc_savable_check", "enc_grapheme_wrap",
          "enc_external_change", "enc_chunk_load", "enc_atomic_write"})
check("audit 八个阶段全部留痕", reports["audit_encdetect"]["all_stages_ran"]
      and reports["audit_encdetect"]["event_count"] >= 8)
check("fallback 所有降级路径安全且错误结构化",
      reports["fallback_encdetect"]["all_safe"] and reports["fallback_encdetect"]["all_errors_structured"])
det = reports["determinism_encdetect"]
check("determinism 三次重放指纹一致", det["deterministic"] and len(set(det["fingerprints"])) == 1)
rp = reports["replay_encdetect"]
check("replay 内置脚本 11 步全部成功", rp["all_steps_ok"] and len(rp["steps"]) == len(m.BUILTIN_SCRIPT) == 11)
check("replay 产物含 notes.txt/result.txt",
      "notes.txt" in rp["final_files"] and "result.txt" in rp["final_files"])

with tempfile.TemporaryDirectory(prefix="encdetect-replay-custom-") as td:
    custom = m.replay_encdetect({"script": [
        {"op": "write_gbk", "name": "a.txt", "text": "你好", "encoding": "gbk"},
        {"op": "probe", "name": "a.txt", "expect": {"encoding": "gbk"}},
        {"op": "wrap", "text": "中文English", "width": 5,
         "expect": {"all_within_width": True, "graphemes_split": 0}},
    ]})
    check("自定义脚本重放可用且断言通过", custom["ok"] and custom["all_steps_ok"])

# ---------------------------------------------------------------------------
print(f"\n共运行 {checks_run} 项检查，失败 {len(failures)} 项。")
if failures:
    print("SOME FAILED:")
    for f in failures:
        print("  -", f)
    print("ALL PASS" if False else "SOME FAILED")
    sys.exit(1)
print("ALL PASS")
sys.exit(0)
