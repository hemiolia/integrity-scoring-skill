#!/usr/bin/env python3
"""
Reusable final deliverable verifier for integrity-scoring reports (MD / JSON-MD sync / PDF text layer).
Project-agnostic: pass --config <project_config.json>. No personal or organization names hardcoded.

Modes:
  1. --self-test                         : Run 14/14 mandatory negative control tests.
  2. <final.md> --config ... --agg-json  : Enforce all 14 strict publication rules.
  3. --check-md-sync <scores.json> <scores.md> : Verify exact N/N parity between JSON & MD table rows.
  4. --check-pdf <report.pdf> --config ...     : Verify 0 literal **, *, HTML tags, and forbidden tokens in PDF text.

Example project_config.json additions for deliverable verification:
{
  "identity_memory_path": "~/.claude/projects/.../identity.md",
  "forbidden_pii_tokens": ["機密企業名", "病院名"],
  "forbidden_title_tokens": ["架空役職名"],
  "wrong_kanji_map": {"誤字体": "正字体"},
  "forbidden_regression_regexes": ["廃止語感", "別件漏えい語"],
  "valid_chair_contexts": ["当事者A議長", "当事者B議長", "両議長"],
  "theory_books": {
    "WWO": ["\\\\bWWO\\\\b", "What We Owe to Each Other"],
    "DT": ["\\\\bDT\\\\b", "The Difficulty of Tolerance"],
    "MD": ["\\\\bMD\\\\b", "Moral Dimensions"],
    "BRR": ["\\\\bBRR\\\\b", "Being Realistic about Reasons"],
    "WDIM": ["\\\\bWDIM\\\\b", "Why Does Inequality Matter"]
  },
  "forbidden_unread_regexes": ["<UnreadBookTitle>"],
  "sections": ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10"]
}
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

WD_JA = "月火水木金土日"
AXES = ["C1", "C2", "C3", "C4", "C5"]

DEFAULT_META_PATS = [
    r"サブエージェント",
    r"\bWave\s*[123]\b",
    r"\bGate\s*[123]\b",
    r"再構築_v\d*",
    r"旧報告書",
    r"(?<![A-Za-z0-9_])v[1-4](?![A-Za-z0-9_])",
    r"\bPG-[1-6]\b|\bPG[1-6]\b",
    r"\bINV[1-9][ab]?\b",
    r"\bF-(?:[A-W]|W[12])\b",
    r"\bCF-[1-8]\b",
    r"開発ログ\.md",
    r"\b00_|\b01_|\b01b_|\b04[abcd]_",
    r"(?<![A-Za-z0-9_])04[abcd](?![A-Za-z0-9_])",
    r"\bSSOT\b",
    r"負の対照",
    r"機械検証",
    r"AIの?(?:推論|分析|監査|再作業)",
]

DEFAULT_BOOKS = {
    "WWO": [r"\bWWO\b", r"What We Owe to Each Other"],
    "DT": [r"\bDT\b", r"The Difficulty of Tolerance"],
    "MD": [r"\bMD\b", r"Moral Dimensions"],
    "BRR": [r"\bBRR\b", r"Being Realistic about Reasons"],
    "WDIM": [r"\bWDIM\b", r"Why Does Inequality Matter"],
}


def load_real_name_patterns(cfg: dict):
    pats = list(cfg.get("forbidden_name_tokens", []))
    mem_path = cfg.get("identity_memory_path")
    if mem_path:
        p = Path(mem_path).expanduser()
        if p.exists():
            text = p.read_text(encoding="utf-8")
            m = re.search(r"\*\*([一-龥]{2,6})（([ぁ-ん]+)\s+([ぁ-ん]+)）\*\*", text)
            if m:
                full_k, sei_h, mei_h = m.group(1), m.group(2), m.group(3)
                pats.extend([full_k, sei_h + mei_h])
                if len(full_k) >= 4:
                    pats.extend([full_k[:2], full_k[2:]])

                def h2k(s):
                    return "".join(chr(ord(c) + 0x60) if "ぁ" <= c <= "ん" else c for c in s)

                pats.extend([h2k(sei_h), h2k(mei_h)])
    return sorted(set(x for x in pats if x), key=len, reverse=True)


def run_hygiene_checks(text: str, cfg: dict, agg: dict = None) -> dict:
    res = {}
    real_pats = load_real_name_patterns(cfg)

    # 1. Real name exposure
    res["01_real_name_exposure"] = [
        (m.start(), p) for p in real_pats for m in re.finditer(re.escape(p), text)
    ]

    # 2. Sensitive PII / paths / credentials
    hits2 = []
    for kw in cfg.get("forbidden_pii_tokens", []):
        if kw:
            for m in re.finditer(re.escape(kw), text, re.IGNORECASE):
                hits2.append((m.start(), m.group(0)))
    for pat in [
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"0[789]0-\d{4}-\d{4}",
        r"(?:password|passwd|secret_key|api_key)\s*[:=]\s*\S+",
        r"/[Uu]sers/[A-Za-z0-9_.-]+/",
        r"/Volumes/",
    ]:
        for m in re.finditer(pat, text, re.IGNORECASE):
            hits2.append((m.start(), m.group(0)))
    res["02_sensitive_pii_or_paths"] = hits2

    # 3. Fabricated/forbidden titles (strictly 0 even if quoted in final report)
    hits3 = []
    for t in cfg.get("forbidden_title_tokens", []):
        if t:
            hits3.extend((m.start(), m.group(0)) for m in re.finditer(re.escape(t), text))
    res["03_forbidden_titles"] = hits3

    # 4. Misused annotation kanji 注 (require 註)
    hits4 = []
    for m in re.finditer(r"注", text):
        s2 = text[max(0, m.start() - 1):m.end() + 1]
        s2f = text[m.start():m.end() + 1]
        if not re.match(r"^注[意目文入力視ぐがぎ]", s2f) and not re.match(r"^[受発]注", s2):
            hits4.append((m.start(), text[max(0, m.start() - 3):m.end() + 3]))
    res["04_chu_kanji_violation"] = hits4

    # 5. Wrong kanji map
    hits5 = []
    for bad_k in cfg.get("wrong_kanji_map", {}).keys():
        if bad_k:
            hits5.extend((m.start(), m.group(0)) for m in re.finditer(re.escape(bad_k), text))
    res["05_wrong_kanji"] = hits5

    # 6. Standalone X referring to Twitter
    res["06_twitter_not_x"] = [
        (m.start(), m.group(0))
        for m in re.finditer(
            r"(?:旧Twitter|旧\s*X|SNS[・の]?\s*X|(?<![A-Za-z0-9_])X（旧Twitter）|(?<![A-Za-z0-9_])X\s*(?:上|投稿|ポスト|アカウント|DM))",
            text,
        )
    ]

    # 7. English-only inside Japanese corner brackets
    res["07_english_in_kagikakko"] = [
        (m.start(), m.group(0))
        for m in re.finditer(r"「[A-Za-z0-9 ,.;:'\"()\-/?!]+」", text)
        if re.search(r"[A-Za-z]{2,}", m.group(0))
    ]

    # 8. AI meta / internal management symbols
    meta_pats = cfg.get("ai_meta_regexes", DEFAULT_META_PATS)
    hits8 = []
    for pat in meta_pats:
        hits8.extend((m.start(), m.group(0)) for m in re.finditer(pat, text))
    res["08_ai_meta_internal_tokens"] = hits8

    # 9. Forbidden regression / S0-leak / PG-1 violation regexes
    hits9 = []
    for pat in cfg.get("forbidden_regression_regexes", []):
        hits9.extend((m.start(), m.group(0)) for m in re.finditer(pat, text))
    res["09_forbidden_regressions_s0_pg1"] = hits9

    # 10. Asymmetric standalone chair title (議長)
    valid_ctx = cfg.get("valid_chair_contexts", ["両議長", "副議長", "議長職", "議長として", "議長を", "議長の立場", "議長間", "議長自身"])
    hits10 = []
    for m in re.finditer(r"(?<![両副前現])議長(?![職名制選])", text):
        ctx = text[max(0, m.start() - 12):min(len(text), m.end() + 8)]
        if any(ok in ctx for ok in valid_ctx):
            continue
        hits10.append((m.start(), ctx))
    res["10_asymmetric_chair_naming"] = hits10

    # 11. Forbidden desktop tags & Mermaid box diagrams
    res["11_forbidden_tags_or_mermaid"] = [
        (m.start(), m.group(0))
        for m in re.finditer(r"sidecar://|<automation-card>|```mermaid", text)
    ]

    # 12. Year-specific weekday mismatches (default 2026)
    yr = int(cfg.get("year_for_weekday_check", 2026))
    hits12 = []
    for m in re.finditer(rf"(?:{yr}年)?(\d{{1,2}})(?:月|/)(\d{{1,2}})日?（([月火水木金土日])）", text):
        mo, dy, wd = int(m.group(1)), int(m.group(2)), m.group(3)
        try:
            actual = WD_JA[date(yr, mo, dy).weekday()]
            if actual != wd:
                hits12.append((m.start(), f"{mo}/{dy}({wd})!=actual({actual})"))
        except ValueError:
            pass
    res["12_weekday_mismatch"] = hits12

    # 13. Theory primary-book coverage + forbidden unread works
    hits13 = []
    books = cfg.get("theory_books", DEFAULT_BOOKS)
    for code, pats in books.items():
        cnt = sum(len(re.findall(p, text)) for p in pats)
        has_full = bool(re.search(pats[1], text)) if len(pats) > 1 else True
        if cnt < 5:
            hits13.append((0, f"{code} under-cited ({cnt}<5)"))
        if not has_full:
            hits13.append((0, f"{code} full title missing"))
    for fp in cfg.get("forbidden_unread_regexes", []):
        for m in re.finditer(fp, text):
            hits13.append((m.start(), f"unread:{m.group(0)}"))
    res["13_theory_books_coverage"] = hits13

    # 14. Quantitative parity with aggregated JSON
    hits14 = []
    if agg is not None:
        lines = text.splitlines()
        for person, pd in agg["persons"].items():
            plines = [ln for ln in lines if person in ln and "|" in ln]
            need = [pd["record_mean_dec"], pd["section_mean_dec"], pd["axis_weighted_dec"]]
            if pd.get("k3_section_mean_dec") and pd["k3_section_mean_dec"] != "N/A":
                need.append(pd["k3_section_mean_dec"])
            if not any(all(val in ln for val in need) for ln in plines):
                hits14.append((0, f"person_summary_mismatch:{person} need={need}"))
            for rid, rd in pd["per_role"].items():
                if not any((f"`{rid}`" in ln and rd["total_dec"] in ln) for ln in plines):
                    hits14.append((0, f"role_mismatch:{person} {rid} need={rd['total_dec']}"))
        for sec in cfg.get("sections", [f"S{i}" for i in range(1, 11)]):
            if sec not in text:
                hits14.append((0, f"missing_section:{sec}"))
        rec_rows = [ln for ln in lines if re.match(r"^\| S\d+ \| 観測[ⅠⅡⅢ] \|", ln)]
        exp_recs = agg["total_records"]
        if len(rec_rows) != exp_recs:
            hits14.append((0, f"master_table_rows:{len(rec_rows)}!={exp_recs}"))
    res["14_quantitative_parity"] = hits14

    return res


def check_md_sync(scores_json: Path, scores_md: Path) -> int:
    """Verify exact N/N parity between scoring JSON and Markdown summary table rows."""
    recs = json.loads(scores_json.read_text(encoding="utf-8"))["records"]
    md_rows = {}
    for ln in scores_md.read_text(encoding="utf-8").splitlines():
        if not re.match(r"^\| S\d+ \|", ln):
            continue
        cols = [c.strip() for c in ln.strip().strip("|").split("|")]
        sec, person = cols[0], cols[2]
        m_rid = re.match(r"^`(R\d+)`", cols[3])
        if not m_rid:
            continue
        rid = m_rid.group(1)
        axes = [None if cols[4 + i] == "N/A" else int(cols[4 + i]) for i in range(5)]
        k_str = cols[9].strip("`")
        m_sc = re.match(r"^\*\*(\d+\.\d+)\*\*", cols[10])
        if not m_sc:
            continue
        md_rows[(sec, person, rid)] = (axes, k_str, m_sc.group(1), cols[11].strip("*"))

    mismatches = []
    for r in recs:
        key = (r["section"], r["person"], r["role_id"])
        exp = ([r[a] for a in AXES], f"{r['valid_axis_count']}/5", r["score_dec"], r["eval_tier"])
        got = md_rows.get(key)
        if got != exp:
            mismatches.append((key, exp, got))
    print(f"JSON_MD_SYNC: {len(recs) - len(mismatches)}/{len(recs)} (md_table_rows={len(md_rows)}, mismatches={len(mismatches)})")
    for mm in mismatches[:20]:
        print("  [MISMATCH]", mm)
    return 0 if (not mismatches and len(md_rows) == len(recs)) else 1


def check_pdf(pdf_path: Path, cfg: dict) -> int:
    """Verify PDF text layer via pdftotext: 0 literal **, *, HTML tags, and forbidden tokens."""
    txt = subprocess.check_output(["pdftotext", str(pdf_path), "-"], text=True, errors="replace")
    txt_now = re.sub(r"\s+", "", txt)
    star2 = [ln[:120] for ln in txt.splitlines() if "**" in ln]
    star1 = [ln[:120] for ln in txt.splitlines() if re.search(r"[^*]\*[^*]", ln) and "＊" not in ln]
    html = [ln[:120] for ln in txt.splitlines() if re.search(r"</?(?:strong|em|code)>", ln)]
    bad = list(load_real_name_patterns(cfg)) + list(cfg.get("forbidden_pii_tokens", [])) + list(cfg.get("forbidden_title_tokens", [])) + list(cfg.get("wrong_kanji_map", {}).keys()) + ["sidecar://", "automation-card", "開発ログ.md"]
    bad_hits = [(kw, txt_now.count(re.sub(r"\s+", "", kw))) for kw in bad if kw and txt_now.count(re.sub(r"\s+", "", kw))]
    reg_hits = [(pat, len(re.findall(pat, txt_now))) for pat in cfg.get("forbidden_regression_regexes", []) if re.findall(pat, txt_now)]
    print(f"PDF_CHARS: {len(txt):,} | LITERAL_**: {len(star2)} | LITERAL_*: {len(star1)} | LITERAL_HTML: {len(html)}")
    print(f"PDF_FORBIDDEN_HITS: {len(bad_hits)} {bad_hits[:10]} | REG_HITS: {len(reg_hits)} {reg_hits[:10]}")
    return 0 if (not star2 and not star1 and not html and not bad_hits and not reg_hits) else 1


def run_negative_controls() -> bool:
    dummy_cfg = {
        "forbidden_name_tokens": ["架空実名"],
        "forbidden_pii_tokens": ["機密企業名"],
        "forbidden_title_tokens": ["架空役職名"],
        "wrong_kanji_map": {"誤漢字": "正漢字"},
        "forbidden_regression_regexes": ["廃止語感"],
        "valid_chair_contexts": ["両議長"],
        "forbidden_unread_regexes": ["UnreadBook"],
        "year_for_weekday_check": 2026,
        "sections": ["S1"],
    }
    dummy_agg = {
        "total_records": 1,
        "persons": {
            "当事者A": {
                "record_mean_dec": "80.0",
                "section_mean_dec": "80.0",
                "axis_weighted_dec": "80.0",
                "k3_section_mean_dec": "80.0",
                "per_role": {"R1": {"total_dec": "80.0"}},
            }
        },
    }
    cases = [
        ("01_real_name_exposure", "本文に架空実名が出現", None),
        ("02_sensitive_pii_or_paths", "連絡先は test@example.com です", None),
        ("03_forbidden_titles", "組織の「架空役職名」", None),
        ("04_chu_kanji_violation", "ここに脚注を示す", None),
        ("05_wrong_kanji", "誤漢字の人名", None),
        ("06_twitter_not_x", "X投稿で確認", None),
        ("07_english_in_kagikakko", "「Moral Dimensions」を参照", None),
        ("08_ai_meta_internal_tokens", "Gate 3 と PG-1 と F-A を参照", None),
        ("09_forbidden_regressions_s0_pg1", "廃止語感が混入", None),
        ("10_asymmetric_chair_naming", "そのとき議長は答えた", None),
        ("11_forbidden_tags_or_mermaid", "```mermaid\nflowchart TD\n```", None),
        ("12_weekday_mismatch", "2026年12月19日（日）開催", None),
        ("13_theory_books_coverage", "参考文献: UnreadBook", None),
        ("14_quantitative_parity", "当事者Aのみ記載", dummy_agg),
    ]
    passed = 0
    for key, sample, agg in cases:
        out = run_hygiene_checks(sample, dummy_cfg, agg)
        if out[key]:
            passed += 1
            print(f"  [NEG_CTRL PASS] {key}")
        else:
            print(f"  [NEG_CTRL FAIL] {key}")
    print(f"NEGATIVE_CONTROLS_CAUGHT: {passed}/{len(cases)}")
    return passed == len(cases)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("final_md", nargs="?")
    ap.add_argument("--config")
    ap.add_argument("--agg-json")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--check-md-sync", nargs=2, metavar=("SCORES_JSON", "SCORES_MD"))
    ap.add_argument("--check-pdf", metavar="REPORT_PDF")
    args = ap.parse_args()

    if args.self_test:
        sys.exit(0 if run_negative_controls() else 2)
    if args.check_md_sync:
        sys.exit(check_md_sync(Path(args.check_md_sync[0]), Path(args.check_md_sync[1])))
    if args.check_pdf:
        if not args.config:
            ap.error("--config is required for --check-pdf")
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        sys.exit(check_pdf(Path(args.check_pdf), cfg))

    if not args.final_md or not args.config or not args.agg_json:
        ap.error("final_md, --config, and --agg-json are required")
    if not run_negative_controls():
        sys.exit(2)

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    agg = json.loads(Path(args.agg_json).read_text(encoding="utf-8"))
    text = Path(args.final_md).read_text(encoding="utf-8")
    res = run_hygiene_checks(text, cfg, agg)
    total_hits = sum(len(v) for v in res.values())
    failed = sum(1 for v in res.values() if v)
    print(f"\nFILE: {Path(args.final_md).name} (chars={len(text):,}, lines={len(text.splitlines()):,})")
    print(f"RULES_FAILED: {failed}/{len(res)} (TOTAL_ERRORS={total_hits})")
    for k, hits in res.items():
        print(f"  {k}: {'PASS' if not hits else f'FAIL ({len(hits)} hits)'}")
        for pos, sn in hits[:10]:
            if pos > 0:
                print(f"    L{text.count(chr(10), 0, pos) + 1}: {sn!r}")
            else:
                print(f"    {sn}")
    sys.exit(0 if total_hits == 0 else 1)


if __name__ == "__main__":
    main()
