#!/usr/bin/env python3
"""Lead capture: update a simple CRM sheet from a batch of incoming leads.
Writes a NEW copy of the CRM; never modifies the inputs.
"""
import argparse
import datetime as dt
import hashlib
import os
import re
import shutil
import sys
import tempfile

import pandas as pd
from openpyxl import Workbook, load_workbook

CRM_COLS = ["lead_id", "name", "email", "company", "source", "need", "status",
            "first_seen", "last_updated", "notes"]
PROTECTED = {"lead_id", "email", "status", "first_seen", "last_updated"}
REVIEW_COLS = ["type", "sheet", "row", "email", "column", "crm_value", "incoming_value"]
CHANGE_COLS = ["action", "crm_row", "lead_id", "email", "column", "old_value", "new_value"]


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
            df = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
        else:
            df = pd.read_excel(path, dtype=str, keep_default_na=False)
    except Exception as e:
        raise Stop(f"Could not read {path}: {e}")
    df.columns = [str(c).strip() for c in df.columns]
    return df



def is_xlsx(path):
    return os.path.splitext(path)[1].lower() in (".xlsx", ".xlsm")


def cell_text(c):
    """Text used for matching/comparing. Formula cells return their formula."""
    v = c.value
    if v is None:
        return ""
    if c.data_type == "f" and not isinstance(v, str):
        v = getattr(v, "text", str(v))  # array formula
    if isinstance(v, dt.datetime) and v.time() == dt.time(0):
        return v.date().isoformat()
    return str(v)


def xlsx_table(path):
    """Read first sheet with openpyxl (formulas kept). Returns (df, formulas{(i,col)}, ws_info)."""
    wb = load_workbook(path, data_only=False)
    ws = wb.worksheets[0]
    rows = list(ws.iter_rows())
    if not rows:
        return pd.DataFrame(), {}, None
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
                formulas[(i, headers[k])] = cell_text(c)
        data.append(vals)
        excel_rows.append(r[0].row)
    df = pd.DataFrame(data, columns=headers, dtype=str)
    return df, formulas, {"excel_rows": excel_rows, "ncols": len(headers),
                          "last_row": ws.max_row, "sheet": ws.title}


def put_text(cell, v):
    """Write a value produced by this run as plain text, never a live formula."""
    cell.value = v
    if isinstance(v, str):
        cell.data_type = "s"


def free_sheet_name(wb, name):
    taken = {n.lower() for n in wb.sheetnames}
    cand, n = name, 2
    while cand.lower() in taken:
        cand, n = f"{name}_{n}", n + 1
    return cand


def add_df_sheet(wb, name, df):
    ws = wb.create_sheet(free_sheet_name(wb, name))
    ws.append(list(df.columns))
    for row in df.itertuples(index=False):
        ws.append([None if (isinstance(v, float) and pd.isna(v)) else v for v in row])
        for cell in ws[ws.max_row]:
            if isinstance(cell.value, str):
                cell.data_type = "s"


def check_output_path(out, inputs, overwrite):
    if os.path.isdir(out):
        raise Stop(f"Output path is a folder: {out}. Give a file path ending in .xlsx.")
    parent = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(parent):
        raise Stop(f"Output folder does not exist: {parent}.")
    if not out.lower().endswith(".xlsx"):
        raise Stop("Output path must end in .xlsx.")
    hit = is_input(out, inputs)
    if hit:
        raise Stop(f"Refusing to write: output path is the same as input file {hit}. "
                   "Choose a new output path.")
    if os.path.lexists(out) and not overwrite:
        raise Stop(f"Output file already exists: {out}. Choose a new name, or pass "
                   "--overwrite-output to replace it.")


def ekey(v):
    return str(v).strip().lower()


def blank(v):
    return str(v).strip() == ""


def need_col(df, name, where):
    hits = [c for c in df.columns if c.lower() == name.lower()]
    if len(hits) == 1:
        return hits[0]
    raise Stop(f"Column '{name}' not found in {where}. Columns found: {list(df.columns)}")


def is_input(path, inputs):
    rp = os.path.realpath(path)
    for f in inputs:
        if rp == os.path.realpath(f) or (os.path.exists(path) and os.path.samefile(path, f)):
            return f
    return None


def next_id_gen(existing):
    nums = [int(m.group(1)) for v in existing for m in [re.fullmatch(r"L-(\d+)", str(v).strip())] if m]
    n = max(nums, default=0)
    used = {str(v).strip() for v in existing}

    def gen():
        nonlocal n
        while True:
            n += 1
            cand = f"L-{n:04d}"
            if cand not in used:
                used.add(cand)
                return cand
    return gen


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("crm", help="current CRM sheet (.csv/.xlsx)")
    p.add_argument("leads", help="batch of new leads (.csv/.xlsx)")
    p.add_argument("--output", help="new output .xlsx path (default: <crm name>_updated_<today>.xlsx)")
    p.add_argument("--today", default=dt.date.today().isoformat(), help="YYYY-MM-DD used for dates")
    p.add_argument("--email-col", default="email", help="email column name (default: email)")
    p.add_argument("--overwrite-output", action="store_true",
                   help="allow replacing an existing output file (never an input)")
    a = p.parse_args(argv)

    try:
        try:
            dt.date.fromisoformat(a.today)
        except ValueError:
            raise Stop(f"--today must be YYYY-MM-DD, got '{a.today}'.")
        for f in (a.crm, a.leads):
            if not os.path.isfile(f):
                raise Stop(f"Input file not found: {f}")
        stem = os.path.splitext(os.path.basename(a.crm))[0]
        out = a.output or os.path.join(os.path.dirname(a.crm), f"{stem}_updated_{a.today}.xlsx")
        check_output_path(out, (a.crm, a.leads), a.overwrite_output)

        before = {f: sha256(f) for f in (a.crm, a.leads)}
        crm_is_xlsx = is_xlsx(a.crm)
        if crm_is_xlsx:
            try:
                crm, crm_formulas, info = xlsx_table(a.crm)
            except Exception as e:
                raise Stop(f"Could not read {a.crm}: {e}")
        else:
            crm, crm_formulas, info = read_table(a.crm), {}, None
        leads_formulas, leads_info = {}, None
        if is_xlsx(a.leads):
            try:
                leads, leads_formulas, leads_info = xlsx_table(a.leads)
            except Exception as e:
                raise Stop(f"Could not read {a.leads}: {e}")
        else:
            leads = read_table(a.leads)
        crm_email = need_col(crm, a.email_col, "CRM")
        lead_email = need_col(leads, a.email_col, "leads batch")
        crm_label = f"sheet '{info['sheet']}' in {a.crm}" if info else f"file {os.path.basename(a.crm)}"
        leads_label = f"sheet '{leads_info['sheet']}' in {a.leads}" if leads_info else f"file {os.path.basename(a.leads)}"
        for c in CRM_COLS:
            if c not in crm.columns:
                crm[c] = ""
        crm_before_rows = len(crm)
        crm = crm.assign(_row=info["excel_rows"] if info else range(2, len(crm) + 2))
        leads = leads.assign(_row=leads_info["excel_rows"] if leads_info else range(2, len(leads) + 2))

        # key column formulas: stop, never guess a match
        for formulas, col, df, label in ((crm_formulas, crm_email, crm, crm_label),
                                         (leads_formulas, lead_email, leads, leads_label)):
            rows = sorted(int(df.at[i, "_row"]) for (i, c) in formulas if c == col)
            if rows:
                raise Stop(f"Key column '{col}' in {label} has formulas at rows "
                           f"{', '.join(map(str, rows))}. Convert them to plain values, then run again.")

        # columns that may be filled / compared: shared, not protected
        fill_cols = [c for c in crm.columns
                     if c not in PROTECTED and c != "_row" and c != crm_email
                     and c.lower() in {x.lower() for x in leads.columns}]
        lead_col = {c: [x for x in leads.columns if x.lower() == c.lower()][0] for c in fill_cols}

        crm_k = crm[crm_email].map(ekey)
        lead_k = leads[lead_email].map(ekey)
        crm_dups = set(crm_k[(crm_k != "") & crm_k.duplicated(keep=False)])
        batch_dups = set(lead_k[(lead_k != "") & lead_k.duplicated(keep=False)])

        review, changes = [], []

        def rv(typ, sheet, row, email, col="", cv="", iv=""):
            review.append({"type": typ, "sheet": sheet, "row": row, "email": email,
                           "column": col, "crm_value": cv, "incoming_value": iv})

        for i in crm.index[crm_k.isin(crm_dups)]:
            rv("duplicate_in_crm", crm_label, int(crm.at[i, "_row"]), crm.at[i, crm_email])

        gen = next_id_gen(crm["lead_id"])
        next_append_row = (info["last_row"] if info else len(crm) + 1) + 1  # header is row 1
        fills = []        # (i, column, value) cells filled in existing rows
        new_rows, appended, filled_cells, updated_leads = [], 0, 0, 0
        crm_lookup = {}
        for i, k in zip(crm.index, crm_k):
            crm_lookup.setdefault(k, []).append(i)

        for j in leads.index:
            k, shown, lrow = lead_k[j], leads.at[j, lead_email], int(leads.at[j, "_row"])
            if k == "":
                rv("missing_email", leads_label, lrow, "")
                continue
            flagged = False
            if k in batch_dups:
                rv("duplicate_in_batch", leads_label, lrow, shown)
                flagged = True
            if k in crm_dups:
                rv("duplicate_in_crm", leads_label, lrow, shown)
                flagged = True
            if flagged:
                continue
            if k in crm_lookup:
                i = crm_lookup[k][0]
                filled_here = False
                for c in fill_cols:
                    iv = str(leads.at[j, lead_col[c]])
                    cv = str(crm.at[i, c])
                    if blank(iv):
                        continue
                    if (i, c) in crm_formulas:
                        rv("formula_cell", crm_label, int(crm.at[i, "_row"]), crm.at[i, crm_email],
                           c, crm_formulas[(i, c)], iv)
                    elif blank(cv):
                        crm.at[i, c] = iv
                        fills.append((i, c, iv))
                        filled_here = True
                        filled_cells += 1
                        changes.append({"action": "fill", "crm_row": int(crm.at[i, "_row"]),
                                        "lead_id": crm.at[i, "lead_id"], "email": crm.at[i, crm_email],
                                        "column": c, "old_value": cv, "new_value": iv})
                    elif cv.strip() != iv.strip():
                        rv("conflict", crm_label, int(crm.at[i, "_row"]), crm.at[i, crm_email], c, cv, iv)
                if filled_here and (i, "last_updated") not in crm_formulas:
                    crm.at[i, "last_updated"] = a.today
                    fills.append((i, "last_updated", a.today))
                    updated_leads += 1
            else:
                row = {c: "" for c in crm.columns if c != "_row"}
                for c in fill_cols:
                    row[c] = str(leads.at[j, lead_col[c]])
                row[crm_email] = str(shown).strip()
                row["lead_id"] = gen()
                row["status"] = "new"
                row["first_seen"] = row["last_updated"] = a.today
                new_rows.append(row)
                appended += 1
                crm_row = next_append_row + len(new_rows) - 1
                changes.append({"action": "append", "crm_row": crm_row, "lead_id": row["lead_id"],
                                "email": row[crm_email], "column": "", "old_value": "", "new_value": ""})

        base_cols = [c for c in crm.columns if c != "_row"]
        out_crm = pd.concat([crm.drop(columns="_row"), pd.DataFrame(new_rows, columns=base_cols)],
                            ignore_index=True)
        rev = pd.DataFrame(review, columns=REVIEW_COLS)
        chg = pd.DataFrame(changes, columns=CHANGE_COLS)
        cnt = lambda t: int((rev["type"] == t).sum()) if len(rev) else 0
        summary = pd.DataFrame([
            ("crm_rows_before", crm_before_rows),
            ("batch_rows", len(leads)),
            ("appended_new_leads", appended),
            ("existing_leads_updated (filled)", updated_leads),
            ("cells_filled", filled_cells),
            ("conflict", cnt("conflict")),
            ("formula_cell", cnt("formula_cell")),
            ("duplicate_in_batch (rows)", cnt("duplicate_in_batch")),
            ("duplicate_in_crm (rows)", cnt("duplicate_in_crm")),
            ("missing_email (rows)", cnt("missing_email")),
            ("crm_rows_after", len(out_crm)),
            ("run_date", a.today),
        ], columns=["metric", "value"])
        assert len(out_crm) == crm_before_rows + appended  # never delete rows

        fd, tmp = tempfile.mkstemp(suffix=".xlsx", prefix=".crm_update_", dir=os.path.dirname(os.path.realpath(out)))
        os.close(fd)
        try:
            if crm_is_xlsx:
                # start from a copy of the CRM workbook: keeps sheets, formulas, formats
                shutil.copyfile(a.crm, tmp)
                wb = load_workbook(tmp)
                ws = wb.worksheets[0]
                hdr = {str(c.value).strip().lower(): c.column for c in ws[1] if c.value is not None}
                added = [c for c in base_cols if c.lower() not in hdr]
                nxt = ws.max_column
                for c in added:  # standard CRM columns missing from the file
                    nxt += 1
                    ws.cell(1, nxt, c)
                    hdr[c.lower()] = nxt
                for i, c, v in fills:
                    put_text(ws.cell(int(crm.at[i, "_row"]), hdr[c.lower()]), v)
                row = info["last_row"]
                src_style_row = row if row >= 2 else None
                for nr in new_rows:
                    row += 1
                    for c in base_cols:
                        v = nr.get(c, "")
                        cell = ws.cell(row, hdr[c.lower()])
                        if src_style_row:
                            cell.number_format = ws.cell(src_style_row, hdr[c.lower()]).number_format
                        if v != "":
                            put_text(cell, v)
            else:
                wb = Workbook()
                ws = wb.active
                ws.title = "CRM"
                ws.append(base_cols)
                for r in out_crm.itertuples(index=False):
                    ws.append([None if v == "" else v for v in r])
                    for cell in ws[ws.max_row]:
                        if isinstance(cell.value, str):
                            cell.data_type = "s"
            add_df_sheet(wb, "Review", rev)
            add_df_sheet(wb, "Changes", chg)
            add_df_sheet(wb, "Summary", summary)
            wb.save(tmp)
            check_output_path(out, (a.crm, a.leads), a.overwrite_output)  # re-check before rename
            os.replace(tmp, out)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)  # only our own temp file from this run

        after = {f: sha256(f) for f in (a.crm, a.leads)}
        print(f"Output written: {out}")
        for _, r in summary.iterrows():
            print(f"  {r['metric']}: {r['value']}")
        for f in (a.crm, a.leads):
            print(f"  hash {'UNCHANGED' if before[f] == after[f] else 'CHANGED'}: {f} "
                  f"before={before[f][:16]} after={after[f][:16]}")
        ok = before == after
        print("INPUT HASH CHECK: " + ("PASS - both inputs unchanged" if ok else "FAIL - an input changed"))
        return 0 if ok else 3
    except Stop as e:
        msg = str(e)
        print(f"STOPPED: {msg}{'' if msg.endswith('.') else '.'} No output written.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
