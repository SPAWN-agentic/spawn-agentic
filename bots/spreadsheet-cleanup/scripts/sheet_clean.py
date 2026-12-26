#!/usr/bin/env python3
"""Spreadsheet cleanup: match rows between a target and a source sheet on a key,
copy source values into a NEW output copy, and flag issues for a person to check.
Never modifies the input files.
"""
import argparse
import hashlib
import datetime as dt
import os
import shutil
import sys
import tempfile

import pandas as pd
from openpyxl import Workbook, load_workbook

REVIEW_COLS = ["type", "sheet", "row", "key", "column", "target_value", "source_value"]


class Stop(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def read_table(path):
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".csv", ".xlsx", ".xlsm"):
        raise Stop(f"Unsupported file type '{ext}' for {path}. Use .csv or .xlsx.")
    try:
        if ext == ".csv":
            return pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
        return pd.read_excel(path, dtype=str, keep_default_na=False)
    except Exception as e:
        raise Stop(f"Could not read {path}: {e}")


def is_xlsx(path):
    return os.path.splitext(path)[1].lower() in (".xlsx", ".xlsm")


def cell_text(c):
    v = c.value
    if v is None:
        return ""
    if c.data_type == "f" and not isinstance(v, str):
        v = getattr(v, "text", str(v))  # array formula
    if isinstance(v, dt.datetime) and v.time() == dt.time(0):
        return v.date().isoformat()
    return str(v)


def xlsx_table(path):
    """First sheet via openpyxl (formulas kept). Returns (df, formulas{(i,col)}, excel_rows)."""
    ws = load_workbook(path, data_only=False).worksheets[0]
    rows = list(ws.iter_rows())
    if not rows:
        return pd.DataFrame(), {}, []
    headers, seen = [], {}
    for c in rows[0]:
        h = "" if c.value is None else str(c.value).strip()
        if h in seen:
            seen[h] += 1
            h = f"{h}.{seen[h]}"
        else:
            seen[h] = 0
        headers.append(h)
    data, formulas, excel_rows = [], {}, []
    for r in rows[1:]:
        if all(c.value is None for c in r):
            continue  # same as pandas: skip fully empty rows
        i = len(data)
        vals = []
        for k, c in enumerate(r):
            vals.append(cell_text(c))
            if c.data_type == "f":
                formulas[(i, headers[k])] = (cell_text(c), c.column)
        data.append(vals)
        excel_rows.append(r[0].row)
    return (pd.DataFrame(data, columns=headers, dtype=str), formulas, excel_rows,
            {"sheet": ws.title, "last_row": ws.max_row})


def load_any(path):
    if is_xlsx(path):
        try:
            return xlsx_table(path)
        except Exception as e:
            raise Stop(f"Could not read {path}: {e}")
    return read_table(path), {}, None, None


def free_sheet_name(wb, name):
    taken = {n.lower() for n in wb.sheetnames}
    cand, n = name, 2
    while cand.lower() in taken:
        cand, n = f"{name}_{n}", n + 1
    return cand


def add_df_sheet(wb, name, df):
    """Write a DataFrame to a new sheet. Every string cell is stored as plain text, so a source value such as
    =HYPERLINK(...) can never become a live formula in the output workbook."""
    ws = wb.create_sheet(free_sheet_name(wb, name))
    ws.append([str(c) for c in df.columns])
    for c in ws[ws.max_row]:
        if isinstance(c.value, str):
            c.data_type = "s"
    for row in df.itertuples(index=False):
        ws.append([None if (isinstance(v, float) and pd.isna(v)) else v for v in row])
        for c in ws[ws.max_row]:
            if isinstance(c.value, str):
                c.data_type = "s"  # plain text, never a live formula


def check_output_path(out, inputs, overwrite):
    if os.path.isdir(out):
        raise Stop(f"Output path is a folder: {out}. Give a file path ending in .xlsx.")
    parent = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(parent):
        raise Stop(f"Output folder does not exist: {parent}.")
    if not out.lower().endswith(".xlsx"):
        raise Stop("Output path must end in .xlsx.")
    for f in inputs:
        if os.path.realpath(out) == os.path.realpath(f) or (
                os.path.exists(out) and os.path.samefile(out, f)):
            raise Stop(f"Refusing to write: output path is the same as input file {f}. "
                       "Choose a new output path.")
    if os.path.lexists(out) and not overwrite:
        raise Stop(f"Output file already exists: {out}. Choose a new name, or pass "
                   "--overwrite-output to replace it.")


def norm(v):
    return str(v).strip().casefold()


def resolve(df, name, where):
    """Find a column by exact name, else by normalized name. Ambiguous -> stop."""
    if name in df.columns:
        return name
    hits = [c for c in df.columns if norm(c) == norm(name)]
    if len(hits) == 1:
        return hits[0]
    raise Stop(f"Column '{name}' not found in {where}. Columns found: {list(df.columns)}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("target", help="target file (.csv/.xlsx); its rows form the Result")
    p.add_argument("source", help="source file (.csv/.xlsx); values are copied from here")
    p.add_argument("--key", required=True, help="key column present in both files")
    p.add_argument("--copy", nargs="*", default=None,
                   help="source columns to copy (default: all source columns except the key)")
    p.add_argument("--output", required=True, help="new output .xlsx path")
    p.add_argument("--overwrite-output", action="store_true",
                   help="allow replacing an existing output file (never an input)")
    a = p.parse_args(argv)

    try:
        for f in (a.target, a.source):
            if not os.path.isfile(f):
                raise Stop(f"Input file not found: {f}")
        check_output_path(a.output, (a.target, a.source), a.overwrite_output)

        before = {f: sha256(f) for f in (a.target, a.source)}
        target, t_formulas, t_rows, t_info = load_any(a.target)
        source, s_formulas, s_rows, s_info = load_any(a.source)

        tk = resolve(target, a.key, "target")
        sk = resolve(source, a.key, "source")
        if a.copy:
            copy_cols = [resolve(source, c, "source") for c in a.copy]
        else:
            copy_cols = [c for c in source.columns if c != sk]

        # spreadsheet row numbers (header is row 1)
        target = target.assign(_row=t_rows if t_rows else range(2, len(target) + 2))
        source = source.assign(_row=s_rows if s_rows else range(2, len(source) + 2))
        t_label = f"sheet '{t_info['sheet']}' in {a.target}" if t_info else f"file {os.path.basename(a.target)}"
        s_label = f"sheet '{s_info['sheet']}' in {a.source}" if s_info else f"file {os.path.basename(a.source)}"
        for formulas, col, df, label in ((t_formulas, tk, target, t_label),
                                         (s_formulas, sk, source, s_label)):
            rows = sorted(int(df.at[i, "_row"]) for (i, c) in formulas if c == col)
            if rows:
                raise Stop(f"Key column '{col}' in {label} has formulas at rows "
                           f"{', '.join(map(str, rows))}. Convert them to plain values, then run again.")
        t_keys = target[tk].map(norm)
        s_keys = source[sk].map(norm)

        review = []

        def add(typ, sheet, row, key, col="", tv="", sv=""):
            review.append({"type": typ, "sheet": sheet, "row": row, "key": key,
                           "column": col, "target_value": tv, "source_value": sv})

        # duplicate keys (blank keys are not treated as duplicates)
        t_dup = set(t_keys[(t_keys != "") & t_keys.duplicated(keep=False)])
        s_dup = set(s_keys[(s_keys != "") & s_keys.duplicated(keep=False)])
        for df, keys, dups, label in ((target, t_keys, t_dup, "target"),
                                      (source, s_keys, s_dup, "source")):
            kcol = tk if label == "target" else sk
            for i in df.index[keys.isin(dups)]:
                add("duplicate_key", label, int(df.at[i, "_row"]), df.at[i, kcol])

        t_set, s_set = set(t_keys) - {""}, set(s_keys) - {""}
        for i in target.index[~t_keys.isin(s_set)]:
            add("unmatched_target", "target", int(target.at[i, "_row"]), target.at[i, tk])
        for i in source.index[~s_keys.isin(t_set)]:
            add("unmatched_source", "source", int(source.at[i, "_row"]), source.at[i, sk])

        # Result: original target columns untouched + added src_ columns
        result = target.drop(columns="_row").copy()
        src_names = {}
        for c in copy_cols:
            name, n = f"src_{c}", 2
            while name in result.columns or name in src_names.values():
                name, n = f"src_{c}_{n}", n + 1
            src_names[c] = name
            result[name] = ""
        result["match_status"] = ""
        src_writes = []  # (target index, result column name, value or ("formula", text, src_col))

        # shared non-key columns (by normalized name) -> compared for mismatches
        t_by_norm = {}
        for c in target.columns:
            if c not in (tk, "_row"):
                t_by_norm.setdefault(norm(c), c)
        shared = [(t_by_norm[norm(c)], c) for c in source.columns
                  if c != sk and norm(c) in t_by_norm]

        s_index = {k: i for i, k in zip(source.index, s_keys)}
        matched = 0
        for i in target.index:
            k = t_keys[i]
            if k == "" or k not in s_set:
                result.at[i, "match_status"] = "unmatched"
                continue
            if k in t_dup or k in s_dup:
                result.at[i, "match_status"] = "duplicate_key - not copied"
                continue
            j = s_index[k]
            matched += 1
            result.at[i, "match_status"] = "matched"
            for c in copy_cols:
                v = source.at[j, c]
                result.at[i, src_names[c]] = v
                src_writes.append((i, src_names[c], v))
            for tc, sc in shared:
                tv, sv = str(target.at[i, tc]), str(source.at[j, sc])
                if (j, sc) in s_formulas:
                    continue  # flagged below as source formula_cell
                if (i, tc) in t_formulas:
                    if sv.strip() != "":
                        add("formula_cell", "both", int(target.at[i, "_row"]), target.at[i, tk],
                            tc, t_formulas[(i, tc)][0], sv)
                elif tv != sv:
                    add("mismatch", "both", int(target.at[i, "_row"]), target.at[i, tk],
                        tc, tv, sv)

        # every source formula cell (non-key) -> formula_cell, copied as plain text
        for (j, sc), (text, _col) in sorted(s_formulas.items(), key=lambda x: (x[0][0], x[0][1])):
            if sc != sk:
                add("formula_cell", s_label, int(source.at[j, "_row"]), source.at[j, sk], sc, "", text)

        rev = pd.DataFrame(review, columns=REVIEW_COLS)
        order = {"duplicate_key": 0, "unmatched_target": 1, "unmatched_source": 2, "mismatch": 3,
                 "formula_cell": 4}
        if len(rev):
            rev = rev.assign(_o=rev["type"].map(order)).sort_values(
                ["_o", "sheet", "row"], kind="stable").drop(columns="_o")
        counts = {t: int((rev["type"] == t).sum()) for t in order}
        summary = pd.DataFrame([
            ("target_rows", len(target)),
            ("source_rows", len(source)),
            ("target_rows_matched_and_copied", matched),
            ("duplicate_key (rows)", counts["duplicate_key"]),
            ("unmatched_target (rows)", counts["unmatched_target"]),
            ("unmatched_source (rows)", counts["unmatched_source"]),
            ("mismatch (cells)", counts["mismatch"]),
            ("formula_cell (cells)", counts["formula_cell"]),
            ("columns_copied", ", ".join(f"{c} -> {src_names[c]}" for c in copy_cols)),
            ("data_sheet", t_info["sheet"] if t_info else "Result"),
            ("input_files_unchanged", "see hash check"),
        ], columns=["metric", "value"])

        # unique new temp file (never an existing file), then atomic rename
        fd, tmp = tempfile.mkstemp(suffix=".xlsx", prefix=".sheet_clean_",
                                   dir=os.path.dirname(os.path.realpath(a.output)))
        os.close(fd)
        try:
            if is_xlsx(a.target):
                # start from a copy of the target workbook: keeps sheets, formulas, formats
                shutil.copyfile(a.target, tmp)
                wb = load_workbook(tmp)
                ws = wb.worksheets[0]
                col_of = {}
                for c in ws[1]:
                    if c.value is not None:
                        col_of.setdefault(str(c.value).strip(), c.column)
                nxt = ws.max_column
                for name in list(src_names.values()) + ["match_status"]:
                    nxt += 1
                    ws.cell(1, nxt, name)
                    col_of[name] = nxt
                for i, name, v in src_writes:
                    if v != "":
                        cell = ws.cell(int(target.at[i, "_row"]), col_of[name], v)
                        cell.data_type = "s"  # plain text, never a live formula
                for i in target.index:
                    st_ = result.at[i, "match_status"]
                    if st_ != "":
                        ws.cell(int(target.at[i, "_row"]), col_of["match_status"], st_)
            else:
                wb = Workbook()
                ws = wb.active
                ws.title = "Result"
                cols = [c for c in result.columns]
                ws.append(cols)
                for r in result.itertuples(index=False):
                    ws.append([None if v == "" else v for v in r])
                    for cell in ws[ws.max_row]:
                        if isinstance(cell.value, str) and cell.value.startswith("="):
                            cell.data_type = "s"
            add_df_sheet(wb, "Review", rev)
            add_df_sheet(wb, "Summary", summary)
            wb.save(tmp)
            check_output_path(a.output, (a.target, a.source), a.overwrite_output)  # re-check
            os.replace(tmp, a.output)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)  # only our own temp file, created this run

        after = {f: sha256(f) for f in (a.target, a.source)}
        ok = before == after
        print(f"Output written: {a.output}")
        for _, r in summary.iloc[:8].iterrows():
            print(f"  {r['metric']}: {r['value']}")
        for f in (a.target, a.source):
            state = "UNCHANGED" if before[f] == after[f] else "CHANGED"
            print(f"  hash {state}: {f} before={before[f][:16]} after={after[f][:16]}")
        print("INPUT HASH CHECK: " + ("PASS - both inputs unchanged" if ok else "FAIL - an input changed"))
        return 0 if ok else 3
    except Stop as e:
        msg = str(e)
        print(f"STOPPED: {msg}{'' if msg.endswith('.') else '.'} No output written.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
