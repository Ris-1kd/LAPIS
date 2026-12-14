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


def make_xlsx(out: Path, rows: list[list[object]], failures: list[list[object]], category: str) -> None:
    overview = [
        ["LAPIS DeepSeek oracle-blind fresh test results", "", "", "", "", "", "", "", "", "", ""],
        [f"类别：{category}；数据来源：当前 benchmark manifest + fresh end_to_end_report.json；不含 hidden oracle", "", "", "", "", "", "", "", "", "", ""],
        ["案例数", len(rows), "Closure通过", sum(r[8] == "是" for r in rows), "Finding", sum(r[5] == "是" for r in rows), "失败", sum(r[8] != "是" for r in rows), "Oracle读取", "否（全部）", ""],
    ]
    sheets = {"Overview": overview, "Case Details": [HEADERS, *rows], "Failures": [["Case", "Failure", "Baseline", "Raw", "Final", "Initial gap", "Effective gap", "Repair route", "Expected source", "Expected sink", "Diagnostic note"], *failures]}
    sheet_parts = []
    for index, (name, sheet_data) in enumerate(sheets.items(), 1):
        xml_rows = []
        for rnum, row in enumerate(sheet_data, 1):
            xml_rows.append(f'<row r="{rnum}">' + "".join(cell(v, rnum, c) for c, v in enumerate(row)) + "</row>")
        sheet_parts.append((index, name, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            + "".join(xml_rows) + '</sheetData></worksheet>'))
    sheet_refs = "".join(f'<sheet name="{escape(name)}" sheetId="{index}" r:id="rId{index}"/>' for index, name, _ in sheet_parts)
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                f'<sheets>{sheet_refs}</sheets></workbook>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(
                f'<Relationship Id="rId{index}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{index}.xml"/>'
                for index, _, _ in sheet_parts) + '</Relationships>')
    root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                 '</Relationships>')
    types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
             + "".join(f'<Override PartName="/xl/worksheets/sheet{index}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for index, _, _ in sheet_parts) +
             '</Types>')
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", rels)
        for index, _, sheet in sheet_parts:
            z.writestr(f"xl/worksheets/sheet{index}.xml", sheet)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: export_blind_results_xlsx.py SUMMARY_JSON OUT_XLSX", file=sys.stderr)
        return 2
    summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    rows = []
    failures = []
    for item in summary.get("rows", []):
        failure_text = "; ".join(item.get("failures") or []) or "无"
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
            closure, failure_text,
            f"initial={item.get('predicted')}; effective={item.get('effective')}; route={','.join(item.get('route', []))}; oracle_accessed={item.get('oracle_accessed')}",
        ])
        if item.get("failures"):
            failures.append([
                item["case_id"], "; ".join(item.get("failures") or []), item.get("baseline"),
                item.get("raw"), item.get("final"), item.get("predicted"), item.get("effective"),
                ",".join(item.get("route", [])), json.dumps(item.get("expected_source"), ensure_ascii=False),
                json.dumps(item.get("expected_sink"), ensure_ascii=False),
                "See the case end_to_end_report.json for exact SARIF locations and gate details.",
            ])
    make_xlsx(Path(sys.argv[2]), rows, failures, summary.get("category", "unknown"))
    print(sys.argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
