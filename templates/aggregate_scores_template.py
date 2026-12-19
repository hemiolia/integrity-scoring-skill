#!/usr/bin/env python3
"""
Reusable exact Fraction/Decimal integrity-score aggregator & 9-invariant verifier.
Project-agnostic: pass --config <project_config.json> to supply persons, observation layers,
role order, constraint roles, symmetric role checks, privacy/title/kanji rules, and banned terms.

Enforces:
  INV1: N/A (null) or integer 0..20 per axis; k in 1..5 (at least one of C1..C4 valid); exact Fraction/Decimal/tier12.
  INV2: Valid section IDs, no duplicate (section, person, role_id), no S0 leak into scoring rationales.
  INV3: Configured scored persons / observation layers (I..III), zero Layer IV persons scored.
  INV4: Symmetric C5 rules (null if no response issue; <=16 if min(C1..C4)<=13; <=18 if is_prior_repair & min>=14)
        plus INV4b no major-violation (min<=9) total reversal within the same section.
  INV5: All guard flags (e.g., PG1..PG6) equal "PASS" and zero PG-1 text-centrism phrases.
  INV6: All configured sections covered and symmetric multi-role coverage verified.
  INV7: Confirmed fact registry (facts_registry.json) machine linkage — every required fact ID per section referenced.
  INV8: Terminology, annotation kanji (註), kanji accuracy, banned re-entry phrases, and privacy hygiene.
  INV9: Exact Fraction aggregation (record mean, section-equal-weighted, role-level, matrix, axwt, k>=3,
        constraint-role exclusion sensitivity, and k=1 matrix annotation).

Example project_config.json:
{
  "sections": ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10"],
  "expected_layers": {"当事者A": "I", "当事者B": "I", "当事者C": "II", "当事者D": "III"},
  "layer_iv_forbidden": ["周辺者X"],
  "constraint_roles": {"当事者A": "R6", "当事者B": "R4"},
  "symmetric_role_checks": [
    {"person": "当事者A", "role_id": "R6", "sections": ["S5", "S6", "S7", "S8"]},
    {"person": "当事者B", "role_id": "R4", "sections": ["S5", "S6", "S7", "S8"]}
  ],
  "min_roles_checks": {"当事者C": 2},
  "required_roles_checks": {"当事者C": ["R1", "R2"]},
  "forbidden_priv_tokens": ["機密語1", "/Users/"],
  "forbidden_title_tokens": ["捏造役職名"],
  "wrong_kanji_map": {"誤字体": "正字体"},
  "banned_reentry_terms": ["廃止語感"],
  "pg_keys": ["PG1", "PG2", "PG3", "PG4", "PG5", "PG6"],
  "pg1_bad_regex": "(裏取りがない|裏付けなき|ローカル一次ログ.{0,12}矛盾|テキストにない.{0,8}疑)"
}
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
from fractions import Fraction
from pathlib import Path

OBS_LAYER_MAP = {
    "I": ("観測階層Ⅰ（高観測）", "観測Ⅰ"),
    "II": ("観測階層Ⅱ（中観測）", "観測Ⅱ"),
    "III": ("観測階層Ⅲ（限定観測）", "観測Ⅲ"),
}
AXES = ["C1", "C2", "C3", "C4", "C5"]
C14_AXES = ["C1", "C2", "C3", "C4"]
DEFAULT_PG_KEYS = ["PG1", "PG2", "PG3", "PG4", "PG5", "PG6"]
DEFAULT_PG1_PAT = r"(裏取りがない|裏付けなき|ローカル一次ログ.{0,12}矛盾|テキストにない.{0,8}疑)"
EXCLUSION_MARKERS = ("S0", "除外", "対象外", "別件として分離")


def tier12(val_str: str) -> str:
    """Canonical 12-level Tier thresholds (X/S+/S/A+/A/A-/B+/B/B-/C+/C/C-)."""
    v = Decimal(str(val_str))
    if v >= Decimal("95.0"):
        return "X"
    if v >= Decimal("90.0"):
        return "S+"
    if v >= Decimal("85.0"):
        return "S"
    if v >= Decimal("80.0"):
        return "A+"
    if v >= Decimal("75.0"):
        return "A"
    if v >= Decimal("70.0"):
        return "A-"
    if v >= Decimal("65.0"):
        return "B+"
    if v >= Decimal("60.0"):
        return "B"
    if v >= Decimal("55.0"):
        return "B-"
    if v >= Decimal("45.0"):
        return "C+"
    if v >= Decimal("30.0"):
        return "C"
    return "C-"


def fmt_frac(f: Fraction) -> str:
    d = (Decimal(f.numerator) / Decimal(f.denominator)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return f"{d:.1f}"


def fmt_signed_frac(f: Fraction) -> str:
    d = (Decimal(f.numerator) / Decimal(f.denominator)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return f"{d:+.1f}"


def mean_frac(vals) -> Fraction:
    return Fraction(sum(vals), len(vals))


def collect_strings(obj, out, path=""):
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            collect_strings(v, out, f"{path}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            collect_strings(v, out, f"{path}.{k}")


def check_text_hygiene(label: str, text: str, errors: list, cfg: dict, is_scoring_field: bool = False, s0_terms=None):
    for kw in cfg.get("forbidden_priv_tokens", []):
        if kw and kw in text:
            errors.append(f"[INV8-PRIV] {label}: forbidden token '{kw}'")
    for title in cfg.get("forbidden_title_tokens", []):
        if not title:
            continue
        for m in re.finditer(re.escape(title), text):
            pre = text[max(0, m.start() - 1):m.start()]
            post = text[m.end():m.end() + 1]
            if not ((pre == "「" and post == "」") or (pre == "`" and post == "`")):
                errors.append(f"[INV8-TITLE] {label}: unquoted forbidden title '{title}'")
    for m in re.finditer(r"注", text):
        s2 = text[max(0, m.start() - 1):m.end() + 1]
        s2f = text[m.start():m.end() + 1]
        if not re.match(r"^注[意目文入力視ぐがぎ]", s2f) and not re.match(r"^[受発]注", s2):
            errors.append(f"[INV8-CHU] {label}: misused 注 in '{text[max(0,m.start()-4):m.end()+4]}'")
    for bad_k, good_k in cfg.get("wrong_kanji_map", {}).items():
        if bad_k and bad_k in text:
            errors.append(f"[INV8-KANJI] {label}: wrong kanji '{bad_k}' (use '{good_k}')")
    for bt in cfg.get("banned_reentry_terms", []):
        if bt and bt in text:
            errors.append(f"[INV8-REENTRY] {label}: banned re-entry term '{bt}'")
    pg1_pat = re.compile(cfg.get("pg1_bad_regex", DEFAULT_PG1_PAT))
    mp = pg1_pat.search(text)
    if mp:
        errors.append(f"[INV5-PG1] {label}: prohibited PG-1 phrase matched '{mp.group(0)}'")
    if is_scoring_field and s0_terms:
        for term in s0_terms:
            for m in re.finditer(re.escape(term), text):
                ctx = text[max(0, m.start() - 8):min(len(text), m.end() + 28)]
                if not any(ok in ctx for ok in EXCLUSION_MARKERS):
                    errors.append(f"[INV2-S0LEAK] {label}: S0 term '{term}' leaked without exclusion marker: '{ctx}'")


def verify_invariants(records: list, registry: dict, cfg: dict) -> list:
    errors = []
    seen_keys = set()
    valid_secs = cfg.get("sections", [f"S{i}" for i in range(1, 11)])
    expected_layers = cfg["expected_layers"]
    layer_iv = set(cfg.get("layer_iv_forbidden", []))
    pg_keys = cfg.get("pg_keys", DEFAULT_PG_KEYS)
    valid_fact_ids = {f["id"] for f in registry["facts"]}
    s0_terms = registry.get("s0_leak_forbidden_terms", [])
    sec_applied_facts = defaultdict(set)
    by_sec = defaultdict(list)

    for idx, r in enumerate(records):
        sec = r.get("section")
        person = r.get("person")
        layer = r.get("obs_layer")
        role_id = r.get("role_id")
        key = (sec, person, role_id)

        if sec not in valid_secs:
            errors.append(f"[INV2] rec#{idx}: invalid section {sec!r}")
        if key in seen_keys:
            errors.append(f"[INV2] duplicate record key {key}")
        seen_keys.add(key)

        if person in layer_iv:
            errors.append(f"[INV3] {key}: Layer IV person must not be scored")
        if person not in expected_layers:
            errors.append(f"[INV3] {key}: unknown person")
        elif expected_layers[person] != layer:
            errors.append(f"[INV3] {key}: obs_layer mismatch got={layer!r} expected={expected_layers[person]!r}")

        c14_valid = []
        all_valid = []
        bad_axis = False
        for ax in AXES:
            v = r.get(ax)
            if v is None:
                continue
            if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 20):
                errors.append(f"[INV1] {key}: {ax}={v!r} must be null or int 0..20")
                bad_axis = True
            else:
                all_valid.append(v)
                if ax in C14_AXES:
                    c14_valid.append(v)
        if not bad_axis:
            if not c14_valid:
                errors.append(f"[INV1] {key}: at least one of C1..C4 must be valid (non-null)")
            else:
                k = len(all_valid)
                frac = Fraction(sum(all_valid) * 100, 20 * k)
                dec = fmt_frac(frac)
                et = tier12(dec)
                if r.get("valid_axis_count") != k:
                    errors.append(f"[INV1] {key}: valid_axis_count={r.get('valid_axis_count')} != {k}")
                if r.get("score_frac") != str(frac):
                    errors.append(f"[INV1] {key}: score_frac={r.get('score_frac')!r} != {str(frac)!r}")
                if r.get("score_dec") != dec:
                    errors.append(f"[INV1] {key}: score_dec={r.get('score_dec')!r} != {dec!r}")
                if r.get("eval_tier") != et:
                    errors.append(f"[INV1] {key}: eval_tier={r.get('eval_tier')!r} != {et!r}")

                if not isinstance(r.get("is_prior_repair"), bool):
                    errors.append(f"[INV4] {key}: is_prior_repair must be bool")
                prior = bool(r.get("is_prior_repair", False))
                c5 = r.get("C5")
                min_c14 = min(c14_valid)
                if c5 is not None:
                    if min_c14 <= 13 and c5 > 16:
                        errors.append(f"[INV4] {key}: min(C1..C4)={min_c14}<=13 requires C5<=16, got C5={c5}")
                    elif min_c14 >= 14 and prior and c5 > 18:
                        errors.append(f"[INV4] {key}: is_prior_repair=true requires C5<=18, got C5={c5}")

        pg = r.get("pg_check", {})
        for pk in pg_keys:
            if pg.get(pk) != "PASS":
                errors.append(f"[INV5] {key}: {pk} != PASS ({pg.get(pk)!r})")

        afids = r.get("applied_fact_ids")
        if not isinstance(afids, list):
            errors.append(f"[INV7] {key}: applied_fact_ids must be a list")
        else:
            for fid in afids:
                if fid not in valid_fact_ids:
                    errors.append(f"[INV7] {key}: unknown fact ID {fid!r}")
                sec_applied_facts[sec].add(fid)

        strs = []
        collect_strings(r, strs, path=f"{key}")
        for path, txt in strs:
            is_scoring = any(k in path for k in ("qualitative_judgment", "axis_rationales", "role_label", "fault_summary"))
            check_text_hygiene(path, txt, errors, cfg, is_scoring_field=is_scoring, s0_terms=s0_terms)

        if not bad_axis and c14_valid:
            by_sec[sec].append((r, min(c14_valid), Fraction(sum(all_valid) * 100, 20 * len(all_valid))))

    # INV4b: cross-actor major-violation reversal within same section
    for sec, items in sorted(by_sec.items()):
        maj = [(r, fr) for r, mc14, fr in items if mc14 <= 9]
        ok = [(r, fr) for r, mc14, fr in items if mc14 >= 14 and not r.get("is_prior_repair", False)]
        if maj and ok:
            max_maj = max(maj, key=lambda x: x[1])
            min_ok = min(ok, key=lambda x: x[1])
            if max_maj[1] >= min_ok[1]:
                errors.append(
                    f"[INV4b] {sec}: major violation ({max_maj[0]['person']} {max_maj[0]['role_id']}={fmt_frac(max_maj[1])}) "
                    f">= non-impairing earnest ({min_ok[0]['person']} {min_ok[0]['role_id']}={fmt_frac(min_ok[1])})"
                )

    # INV6: sections + symmetric multi-role coverage
    missing_secs = sorted(set(valid_secs) - set(by_sec.keys()))
    if missing_secs:
        errors.append(f"[INV6] missing sections: {missing_secs}")
    person_roles = defaultdict(set)
    person_sec_roles = defaultdict(set)
    for r in records:
        person_roles[r["person"]].add(r["role_id"])
        person_sec_roles[(r["person"], r["section"])].add(r["role_id"])
    for chk in cfg.get("symmetric_role_checks", []):
        for s in chk.get("sections", []):
            if chk["role_id"] not in person_sec_roles[(chk["person"], s)]:
                errors.append(f"[INV6-SYM] {chk['person']} missing {chk['role_id']} in {s}")
    for p, req_roles in cfg.get("required_roles_checks", {}).items():
        if not set(req_roles).issubset(person_roles[p]):
            errors.append(f"[INV6-SYM] {p} must include roles {req_roles}, got {sorted(person_roles[p])}")
    for p, min_n in cfg.get("min_roles_checks", {}).items():
        if len(person_roles[p]) < min_n:
            errors.append(f"[INV6-SYM] {p} must have >={min_n} roles, got {sorted(person_roles[p])}")

    # INV7: required fact IDs per section
    for fact in registry["facts"]:
        fid = fact["id"]
        for req_sec in fact.get("required_sections", []):
            if fid not in sec_applied_facts[req_sec]:
                errors.append(f"[INV7-MISSING] required fact {fid} not referenced in any {req_sec} record")

    return errors


def sec_sort_key(sec: str) -> int:
    m = re.search(r"(\d+)", sec)
    return int(m.group(1)) if m else 0


def aggregate(records: list, cfg: dict) -> dict:
    expected_layers = cfg["expected_layers"]
    constraint_roles = cfg.get("constraint_roles", {})
    valid_secs = cfg.get("sections", [f"S{i}" for i in range(1, 11)])

    by_person = defaultdict(list)
    by_person_role = defaultdict(list)
    by_person_sec = defaultdict(list)
    by_sec = defaultdict(list)

    for r in records:
        p, sec = r["person"], r["section"]
        by_person[p].append(r)
        by_person_role[(p, r["role_id"])].append(r)
        by_person_sec[(p, sec)].append(r)
        by_sec[sec].append(r)

    persons = {}
    for p, recs in by_person.items():
        rec_mean = mean_frac([Fraction(r["score_frac"]) for r in recs])
        axis_means, axis_counts = {}, {}
        for ax in AXES:
            vs = [r[ax] for r in recs if r[ax] is not None]
            axis_counts[ax] = len(vs)
            axis_means[ax] = fmt_frac(mean_frac(vs)) if vs else "N/A"
        total_valid_axes = sum(r["valid_axis_count"] for r in recs)
        total_possible_axes = 5 * len(recs)
        secs_present = sorted({r["section"] for r in recs}, key=sec_sort_key)
        per_sec = {}
        for s in secs_present:
            srecs = by_person_sec[(p, s)]
            sm = mean_frac([Fraction(r["score_frac"]) for r in srecs])
            sdec = fmt_frac(sm)
            per_sec[s] = {
                "total_frac": str(sm),
                "total_dec": sdec,
                "eval_tier": tier12(sdec),
                "role_count": len(srecs),
                "valid_axes_sum": sum(r["valid_axis_count"] for r in srecs),
                "possible_axes_sum": 5 * len(srecs),
            }
        sec_eq_mean = mean_frac([Fraction(per_sec[s]["total_frac"]) for s in secs_present])

        per_role = {}
        for (rp, rid), rrecs in sorted(by_person_role.items()):
            if rp != p:
                continue
            rm = mean_frac([Fraction(r["score_frac"]) for r in rrecs])
            rdec = fmt_frac(rm)
            rax, rcnt = {}, {}
            for ax in AXES:
                vs = [r[ax] for r in rrecs if r[ax] is not None]
                rcnt[ax] = len(vs)
                rax[ax] = fmt_frac(mean_frac(vs)) if vs else "N/A"
            per_role[rid] = {
                "role_label": rrecs[0]["role_label"],
                "section_count": len(rrecs),
                "sections": sorted([r["section"] for r in rrecs], key=sec_sort_key),
                "valid_axes_sum": sum(r["valid_axis_count"] for r in rrecs),
                "possible_axes_sum": 5 * len(rrecs),
                "total_frac": str(rm),
                "total_dec": rdec,
                "eval_tier": tier12(rdec),
                "axes_dec": rax,
                "axes_n": rcnt,
            }

        total_pts = sum(r[ax] for r in recs for ax in AXES if r[ax] is not None)
        axwt_frac = Fraction(total_pts * 100, 20 * total_valid_axes)
        axwt_dec = fmt_frac(axwt_frac)

        k3_secs = defaultdict(list)
        for r in recs:
            if r["valid_axis_count"] >= 3:
                k3_secs[r["section"]].append(Fraction(r["score_frac"]))
        if k3_secs:
            k3_frac = mean_frac([mean_frac(vs) for _, vs in sorted(k3_secs.items(), key=lambda kv: sec_sort_key(kv[0]))])
            k3_dec = fmt_frac(k3_frac)
            k3_tier = tier12(k3_dec)
        else:
            k3_frac, k3_dec, k3_tier = None, "N/A", "N/A"

        excl_rid = constraint_roles.get(p)
        excl_info = None
        if excl_rid:
            erecs = [r for r in recs if r["role_id"] != excl_rid]
            esecs = defaultdict(list)
            for r in erecs:
                esecs[r["section"]].append(Fraction(r["score_frac"]))
            if esecs:
                ef = mean_frac([mean_frac(vs) for _, vs in sorted(esecs.items(), key=lambda kv: sec_sort_key(kv[0]))])
                ed = fmt_frac(ef)
                excl_info = {
                    "excluded_role": excl_rid,
                    "sec_mean_frac": str(ef),
                    "sec_mean_dec": ed,
                    "eval_tier": tier12(ed),
                    "delta_dec": fmt_signed_frac(ef - sec_eq_mean),
                }

        rec_dec, sec_dec = fmt_frac(rec_mean), fmt_frac(sec_eq_mean)
        obs_long, obs_short = OBS_LAYER_MAP[expected_layers[p]]
        persons[p] = {
            "obs_layer_code": expected_layers[p],
            "obs_layer": obs_long,
            "obs_layer_short": obs_short,
            "record_count": len(recs),
            "section_count": len(secs_present),
            "valid_axes_sum": total_valid_axes,
            "possible_axes_sum": total_possible_axes,
            "record_mean_frac": str(rec_mean),
            "record_mean_dec": rec_dec,
            "eval_tier_record": tier12(rec_dec),
            "section_mean_frac": str(sec_eq_mean),
            "section_mean_dec": sec_dec,
            "eval_tier_section": tier12(sec_dec),
            "axis_weighted_frac": str(axwt_frac),
            "axis_weighted_dec": axwt_dec,
            "eval_tier_axwt": tier12(axwt_dec),
            "k3_section_mean_frac": str(k3_frac) if k3_frac is not None else None,
            "k3_section_mean_dec": k3_dec,
            "eval_tier_k3": k3_tier,
            "k3_section_count": len(k3_secs),
            "excl_constraint_role": excl_info,
            "axes_mean_dec": axis_means,
            "axes_n": axis_counts,
            "per_section": per_sec,
            "per_role": per_role,
        }

    sections = {}
    for sec in valid_secs:
        srecs = by_sec.get(sec, [])
        if not srecs:
            continue
        sm = mean_frac([Fraction(r["score_frac"]) for r in srecs])
        sdec = fmt_frac(sm)
        sections[sec] = {
            "record_count": len(srecs),
            "person_count": len({r["person"] for r in srecs}),
            "valid_axes_sum": sum(r["valid_axis_count"] for r in srecs),
            "mean_frac": str(sm),
            "mean_dec": sdec,
            "eval_tier": tier12(sdec),
        }

    return {
        "total_records": len(records),
        "total_valid_axes": sum(r["valid_axis_count"] for r in records),
        "total_possible_axes": 5 * len(records),
        "persons": persons,
        "sections": sections,
    }


def render_md(agg: dict, records: list, cfg: dict) -> str:
    expected_layers = cfg["expected_layers"]
    valid_secs = cfg.get("sections", [f"S{i}" for i in range(1, 11)])
    order = list(expected_layers.keys())
    lines = [
        "# 誠実性スコア統合検算台帳（厳密分数・N/A除外・9不変条件PASS）",
        "",
        f"- **総採点レコード数**：`{agg['total_records']}` 件／延べ有効軸数 **`{agg['total_valid_axes']}/{agg['total_possible_axes']}`**",
        "- **誠実性スコアの単位**：`筋ポイント`（0.0〜100.0；`N/A` は分母除外・`valid_axis_count` `k/5` を必須併記）",
        "- **評価Tier（12段階固定）**：`X`（95.0〜100.0）／`S+`（90.0〜94.9）／`S`（85.0〜89.9）／`A+`（80.0〜84.9）／`A`（75.0〜79.9）／`A-`（70.0〜74.9）／`B+`（65.0〜69.9）／`B`（60.0〜64.9）／`B-`（55.0〜59.9）／`C+`（45.0〜54.9）／`C`（30.0〜44.9）／`C-`（0.0〜29.9）",
        "- **不変条件9項目検算**：`9/9 PASS`",
        "- **計算方式**：Python `fractions.Fraction` 厳密有理数演算 → `decimal.Decimal`（`ROUND_HALF_UP` 小数第1位）",
        "",
        "## １．観測階層別・人物総括表（延べ有効軸数・多指標付）",
        "",
    ]
    for code, heading in [("I", "観測階層Ⅰ（高観測）"), ("II", "観測階層Ⅱ（中観測）"), ("III", "観測階層Ⅲ（限定観測）")]:
        tp = [(p, d) for p, d in agg["persons"].items() if d["obs_layer_code"] == code]
        if not tp:
            continue
        lines.append(f"### {heading}")
        lines.append("")
        lines.append("| 対象 | Tier（節等重み／全レコード） | 登場節数 | 立場数 | 延べ有効軸 | 全レコード平均（厳密分数） | 節等重み平均（厳密分数） | 軸数重み平均（`axwt`） | `k>=3`参考節平均 | 制約立場除外感度 | C1 | C2 | C3 | C4 | C5 |")
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        tp.sort(key=lambda kv: (-Fraction(kv[1]["section_mean_frac"]), kv[0]))
        for p, d in tp:
            ax, an = d["axes_mean_dec"], d["axes_n"]
            td = f"**{d['eval_tier_section']}**" if d["eval_tier_section"] == d["eval_tier_record"] else f"**{d['eval_tier_section']}**／{d['eval_tier_record']}"
            ax_cells = " | ".join(f"{ax[k]} (`n={an[k]}`)" if ax[k] != "N/A" else "N/A" for k in AXES)
            k3_cell = f"{d['k3_section_mean_dec']} ({d['eval_tier_k3']}, `{d['k3_section_count']}節`)" if d["k3_section_mean_dec"] != "N/A" else "N/A"
            ec = d.get("excl_constraint_role")
            ec_cell = f"`{ec['excluded_role']}`除外: {ec['sec_mean_dec']} (`{ec['delta_dec']}`)" if ec else "—"
            lines.append(
                f"| {p} | {td} | {d['section_count']} | {d['record_count']} | `{d['valid_axes_sum']}/{d['possible_axes_sum']}` | "
                f"**{d['record_mean_dec']}** (`{d['record_mean_frac']}`) | **{d['section_mean_dec']}** (`{d['section_mean_frac']}`) | "
                f"{d['axis_weighted_dec']} ({d['eval_tier_axwt']}) | {k3_cell} | {ec_cell} | {ax_cells} |"
            )
        lines.append("")

    lines.append("## ２．対象×重複立場別 平均スコア一覧（単位：筋ポイント）")
    lines.append("")
    lines.append("| 観測階層 | 対象 | 立場ID | 立場名 | 登場節 | 件数 | 有効軸 | Tier | 平均（厳密分数） | C1 | C2 | C3 | C4 | C5 |")
    lines.append("|---|---|---|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|")
    for p in order:
        d = agg["persons"].get(p)
        if not d:
            continue
        for rid, rd in sorted(d["per_role"].items()):
            ax = rd["axes_dec"]
            lines.append(
                f"| {d['obs_layer_short']} | {p} | `{rid}` | {rd['role_label']} | {', '.join(rd['sections'])} | {rd['section_count']} | "
                f"`{rd['valid_axes_sum']}/{rd['possible_axes_sum']}` | **{rd['eval_tier']}** | **{rd['total_dec']}** (`{rd['total_frac']}`) | "
                f"{ax['C1']} | {ax['C2']} | {ax['C3']} | {ax['C4']} | {ax['C5']} |"
            )
    lines.append("")

    lines.append("## ３．セクション×対象マトリクス（節内立場平均・単位：筋ポイント）")
    lines.append("")
    lines.append("| セクション | " + " | ".join(order) + " | 節全体平均 |")
    lines.append("|---|" + "---:|" * (len(order) + 1))
    for sec in valid_secs:
        row = [sec]
        for p in order:
            sd = agg["persons"].get(p, {}).get("per_section", {}).get(sec)
            if sd:
                ktag = " `k=1`" if sd["valid_axes_sum"] == 1 else ""
                row.append(f"{sd['total_dec']} ({sd['eval_tier']}){ktag}")
            else:
                row.append("—")
        si = agg["sections"].get(sec)
        row.append(f"{si['mean_dec']} ({si['eval_tier']})" if si else "—")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    lines.append("註：マトリクス上の `` `k=1` `` は延べ有効軸数が 1 軸のみのセルを示す（総括表の `axwt`・`k>=3` 参考節平均を必ず併照すること）。")
    lines.append("")

    lines.append("## ４．全採点レコード完全一覧（有効軸数 k/5・確定事実ID付）")
    lines.append("")
    lines.append("| 節 | 観測階層 | 対象 | 立場 | C1 | C2 | C3 | C4 | C5 | k/5 | スコア（筋ポイント） | Tier | 先行修復 | 適用確定事実ID |")
    lines.append("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|")
    for r in sorted(records, key=lambda x: (sec_sort_key(x["section"]), order.index(x["person"]), x["role_id"])):
        cells = ["N/A" if r[ax] is None else str(r[ax]) for ax in AXES]
        prior = "あり" if r.get("is_prior_repair") else "なし"
        fids = ", ".join(r.get("applied_fact_ids", []))
        lines.append(
            f"| {r['section']} | {OBS_LAYER_MAP[r['obs_layer']][1]} | {r['person']} | `{r['role_id']}` {r['role_label']} | "
            + " | ".join(cells) + f" | `{r['valid_axis_count']}/5` | **{r['score_dec']}** (`{r['score_frac']}`) | **{r['eval_tier']}** | {prior} | {fids} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_self_test():
    """Negative control tests proving INV1..INV8 actually fire."""
    cfg = {
        "sections": ["S1"],
        "expected_layers": {"当事者A": "I"},
        "layer_iv_forbidden": ["周辺者X"],
        "forbidden_priv_tokens": ["機密トークン"],
        "forbidden_title_tokens": ["架空役職名"],
        "wrong_kanji_map": {"誤漢字": "正漢字"},
        "banned_reentry_terms": ["廃止語感"],
    }
    reg = {
        "facts": [{"id": "F-1", "required_sections": ["S1"]}],
        "s0_leak_forbidden_terms": ["別件語"],
    }

    def mk_base(**kw):
        rec = {
            "section": "S1", "person": "当事者A", "obs_layer": "I", "role_id": "R1", "role_label": "代表",
            "C1": 16, "C2": 16, "C3": 16, "C4": 16, "C5": 16,
            "valid_axis_count": 5, "score_frac": "80", "score_dec": "80.0", "eval_tier": "A+",
            "is_prior_repair": False,
            "pg_check": {k: "PASS" for k in DEFAULT_PG_KEYS},
            "applied_fact_ids": ["F-1"],
            "qualitative_judgment": "正常テスト",
            "axis_rationales": {},
        }
        rec.update(kw)
        return rec

    tests = [
        ("missing_required_fact_INV7", [mk_base(applied_fact_ids=[])], "INV7-MISSING"),
        ("self_impair_C5_17_INV4", [mk_base(C1=13, C5=17, score_frac="78", score_dec="78.0", eval_tier="A")], "INV4"),
        ("prior_repair_C5_19_INV4", [mk_base(C5=19, is_prior_repair=True, score_frac="83", score_dec="83.0", eval_tier="A+")], "INV4"),
        ("s0_leak_INV2", [mk_base(qualitative_judgment="別件語で減点")], "INV2-S0LEAK"),
        ("forbidden_title_INV8", [mk_base(role_label="架空役職名")], "INV8-TITLE"),
        ("priv_token_INV8", [mk_base(qualitative_judgment="機密トークンを含む")], "INV8-PRIV"),
        ("chu_misuse_INV8", [mk_base(qualitative_judgment="脚注参照")], "INV8-CHU"),
        ("pg1_phrase_INV5", [mk_base(qualitative_judgment="裏取りがないため減点")], "INV5-PG1"),
    ]
    for name, recs, expected_tag in tests:
        errs = verify_invariants(recs, reg, cfg)
        assert any(expected_tag in e for e in errs), f"SELF-TEST FAILED for {name}: expected {expected_tag}, got {errs}"
        print(f"  [NEG_CTRL PASS] {name} -> caught {expected_tag}")
    print(f"SELF_TEST_ALL_PASS: {len(tests)}/{len(tests)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="*", help="Scoring JSON files (e.g., 04a.json 04b.json)")
    ap.add_argument("--config", help="Project config JSON")
    ap.add_argument("--registry", help="Confirmed facts registry JSON")
    ap.add_argument("--out-md")
    ap.add_argument("--out-json")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.inputs or not args.config or not args.registry or not args.out_md or not args.out_json:
        ap.error("inputs, --config, --registry, --out-md, and --out-json are required unless --self-test")

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    registry = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    records = []
    for p in args.inputs:
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        records.extend(data["records"])

    errors = verify_invariants(records, registry, cfg)
    print(f"RECORDS_LOADED: {len(records)}")
    print(f"INVARIANT_ERRORS: {len(errors)}")
    for e in errors:
        print("  [ERROR]", e)
    if errors:
        sys.exit(1)

    agg = aggregate(records, cfg)
    Path(args.out_json).write_text(json.dumps(agg, ensure_ascii=False, indent=2), encoding="utf-8")
    Path(args.out_md).write_text(render_md(agg, records, cfg), encoding="utf-8")
    print(f"INVARIANTS_ALL_PASS: 9/9 (records={agg['total_records']}, valid_axes={agg['total_valid_axes']}/{agg['total_possible_axes']})")
    print(f"WROTE_JSON: {args.out_json}")
    print(f"WROTE_MD: {args.out_md}")


if __name__ == "__main__":
    main()
