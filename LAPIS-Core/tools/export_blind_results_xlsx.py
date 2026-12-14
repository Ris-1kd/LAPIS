#!/usr/bin/env python3
"""Export a blind-suite JSON directory to a portable XLSX workbook."""

from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape


HEADERS = [
    "项目", "CVE", "案例类型", "预期存在漏洞", "首次分析是否报警",
    "补充后是否检测到CVE", "首次是否漏报", "最终是否误报", "是否完整通过",
    "原因与说明", "相关代码与分析依据",
]


def cell(value: object, row: int, col: int) -> str:
    ref = f"{chr(65 + col)}{row}"
    text = escape(str(value if value is not None else ""))
    return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


def make_xlsx(out: Path, rows: list[list[object]], category: str) -> None:
    all_rows = [
        ["LAPIS DeepSeek oracle-blind fresh test results", "", "", "", "", "", "", "", "", "", ""],
        [f"类别：{category}；数据来源：当前 benchmark manifest + fresh end_to_end_report.json；不含 hidden oracle", "", "", "", "", "", "", "", "", "", ""],
        ["案例数", len(rows), "Closure通过", sum(r[8] == "是" for r in rows), "Finding", sum(r[5] == "是" for r in rows), "失败", sum(r[8] != "是" for r in rows), "Oracle读取", "否（全部）", ""],
        HEADERS,
        *rows,
    ]
    sheet_rows = []
    for rnum, row in enumerate(all_rows, 1):
        sheet_rows.append(f'<row r="{rnum}">' + "".join(cell(v, rnum, c) for c, v in enumerate(row)) + "</row>")
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             '<sheetData>' + "".join(sheet_rows) + '</sheetData></worksheet>')
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="blind-results" sheetId="1" r:id="rId1"/></sheets></workbook>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '</Relationships>')
    root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                 '</Relationships>')
    types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
             '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
             '</Types>')
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", rels)
        z.writestr("xl/worksheets/sheet1.xml", sheet)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: export_blind_results_xlsx.py SUMMARY_JSON OUT_XLSX", file=sys.stderr)
        return 2
    summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    rows = []
    for item in summary.get("rows", []):
        failures = "; ".join(item.get("failures") or []) or "无"
        closure = "是" if item.get("closure") else "否"
        raw = item.get("raw")
        final = item.get("final")
        match = re.match(r"^(cve-\d{4}-\d+)-(.+)$", item["case_id"], re.IGNORECASE)
        cve = match.group(1).upper() if match else item["case_id"].upper()
        project = match.group(2) if match else item["case_id"]
        rows.append([
            project, cve, summary.get("category"), "是",
            "是" if raw == "finding" else "否", "是" if final == "finding" else "否",
            "否" if raw == "finding" else "是", "是" if final == "invalid_finding" else "否",
            closure, failures,
            f"initial={item.get('predicted')}; effective={item.get('effective')}; route={','.join(item.get('route', []))}; oracle_accessed={item.get('oracle_accessed')}",
        ])
    make_xlsx(Path(sys.argv[2]), rows, summary.get("category", "unknown"))
    print(sys.argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
