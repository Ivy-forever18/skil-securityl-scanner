#!/usr/bin/env python3
"""Normalize five scanner outputs and build a false-positive review queue."""

from __future__ import annotations

import argparse, csv, json, re
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd
import pyarrow.dataset as ds

SCANNERS = ["skillspector", "skillfortify", "agentseal", "cisco", "semgrep"]
RANK = {"info": 0, "low": 1, "medium": 2, "warning": 2, "high": 3, "critical": 4, "error": 4}


def sev(x): return str(x or "unknown").lower()
def finding(scanner, sid, rule, severity, path="", line="", evidence="", title=""):
    return {"sample_id": sid, "scanner": scanner, "rule_id": str(rule or "unknown"),
            "severity": sev(severity), "file_path": str(path or ""), "line": str(line or ""),
            "title": str(title or ""), "evidence": str(evidence or "")[:2000]}


def parse(scanner, sid, d):
    out=[]
    if scanner == "skillspector":
        for x in d.get("issues",[]):
            loc=x.get("location") or {}
            out.append(finding(scanner,sid,x.get("rule_id") or x.get("id") or x.get("code"),x.get("severity"),
                               x.get("file") or x.get("path") or loc.get("file"),x.get("line") or loc.get("line"),
                               x.get("evidence") or x.get("description") or x.get("message"),x.get("title")))
    elif scanner == "skillfortify":
        for x in d.get("findings",[]):
            out.append(finding(scanner,sid,x.get("rule_id") or x.get("code") or x.get("id"),x.get("severity"),
                               x.get("file") or x.get("path"),x.get("line"),x.get("evidence") or x.get("message") or x.get("description"),x.get("title")))
    elif scanner == "agentseal":
        for result in d.get("skill_results",[]):
            for x in result.get("findings",[]):
                out.append(finding(scanner,sid,x.get("code") or x.get("rule_id"),x.get("severity"),result.get("path"),x.get("line"),
                                   x.get("evidence") or x.get("description"),x.get("title")))
    elif scanner == "cisco":
        for x in d.get("findings",[]):
            out.append(finding(scanner,sid,x.get("rule_id") or x.get("id"),x.get("severity"),x.get("file_path"),x.get("line_number"),
                               x.get("snippet") or x.get("description"),x.get("title")))
    elif scanner == "semgrep":
        for x in d.get("results",[]):
            extra=x.get("extra",{}); start=x.get("start",{})
            out.append(finding(scanner,sid,x.get("check_id"),extra.get("severity"),x.get("path"),start.get("line"),
                               extra.get("lines") or extra.get("message"),extra.get("message")))
    return out


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--sample',type=Path,required=True); ap.add_argument('--manifest',type=Path,required=True)
    ap.add_argument('--results',type=Path,required=True); ap.add_argument('--audits',type=Path,required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args()
    sample=pd.read_csv(a.sample,dtype=str).fillna(""); manifest=pd.DataFrame(json.loads(a.manifest.read_text()))
    sample=sample.merge(manifest[["sample_id","version","skill_md_source"]],on="sample_id",how="left",suffixes=("","_scanned"))
    audit_cols=["publisher","slug","version","sec_status","sp_status","sp_score","sp_recommendation","llm_verdict"]
    audits=ds.dataset(sorted(a.audits.glob('version_audits.part*.parquet')),format='parquet').to_table(columns=audit_cols).to_pandas()
    sample=sample.merge(audits,left_on=["publisher","slug","version_scanned"],right_on=["publisher","slug","version"],how="left",suffixes=("","_audit"))
    findings=[]; counts=defaultdict(lambda:Counter())
    for row in sample.itertuples(index=False):
        for scanner in SCANNERS:
            p=a.results/scanner/f"{row.sample_id}.json"; d=json.loads(p.read_text())
            fs=parse(scanner,row.sample_id,d); findings.extend(fs); counts[row.sample_id][scanner]=len(fs)
    meta=sample.set_index('sample_id').to_dict('index')
    for f in findings:
        c=counts[f['sample_id']]; positive=[s for s in SCANNERS if c[s]>0]; m=meta[f['sample_id']]; reasons=[]
        text=' '.join([f['rule_id'],f['title'],f['file_path'],f['evidence']]).lower()
        if len(positive)==1: reasons.append('isolated_single_scanner')
        if RANK.get(f['severity'],-1)<=1: reasons.append('info_or_low_severity')
        if re.search(r'license|manifest|metadata|format|magic.mismatch|missing.field',text): reasons.append('format_or_policy_only')
        if re.search(r'(^|/)(references?|docs?|examples?|tests?)(/|$)|readme|example|sample',f['file_path'].lower()): reasons.append('documentation_or_example_path')
        if str(m.get('sec_status','')).lower()=='clean' and len(positive)==1: reasons.append('platform_clean_and_other_scanners_clear')
        f.update({"positive_scanner_count":len(positive),"positive_scanners":"|".join(positive),"platform_sec_status":m.get('sec_status',''),
                  "platform_sp_status":m.get('sp_status',''),"popularity_decile":m.get('popularity_decile',''),
                  "fp_candidate":bool(reasons),"fp_candidate_reasons":"|".join(reasons),"skill_md_source":m.get('skill_md_source','')})
    rows=[]
    for sid,m in meta.items():
        c=counts[sid]; positive=[s for s in SCANNERS if c[s]>0]
        rows.append({"sample_id":sid,"publisher":m['publisher'],"slug":m['slug'],"popularity_decile":m['popularity_decile'],
                     **{f"{s}_finding_count":c[s] for s in SCANNERS},"positive_scanner_count":len(positive),
                     "positive_scanners":"|".join(positive),"platform_sec_status":m.get('sec_status',''),"platform_sp_status":m.get('sp_status','')})
    a.output.mkdir(parents=True,exist_ok=True)
    pd.DataFrame(findings).to_csv(a.output/'normalized_findings.csv',index=False)
    pd.DataFrame([x for x in findings if x['fp_candidate']]).to_csv(a.output/'false_positive_candidates.csv',index=False)
    pd.DataFrame(rows).to_csv(a.output/'sample_matrix.csv',index=False)
    summary={"samples":len(rows),"findings":len(findings),"fp_candidates":sum(x['fp_candidate'] for x in findings),
             "scanner_positive_samples":{s:sum(counts[r['sample_id']][s]>0 for r in rows) for s in SCANNERS},
             "consensus":dict(Counter(r['positive_scanner_count'] for r in rows)),
             "isolated_positive_samples":sum(r['positive_scanner_count']==1 for r in rows),
             "two_or_more_positive_samples":sum(r['positive_scanner_count']>=2 for r in rows),
             "five_tool_positive_samples":sum(r['positive_scanner_count']==5 for r in rows),
             "candidate_reasons":dict(Counter(z for x in findings for z in x['fp_candidate_reasons'].split('|') if z))}
    (a.output/'summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False)+'\n')
    rules=pd.DataFrame(findings).groupby(['scanner','rule_id']).agg(findings=('rule_id','size'),fp_candidates=('fp_candidate','sum')).reset_index()
    rules['candidate_rate']=rules.fp_candidates/rules.findings;rules.sort_values(['fp_candidates','findings'],ascending=False).to_csv(a.output/'rule_candidate_rates.csv',index=False)
    lines=["# Five-scanner false-positive review", "", f"- Samples: {len(rows):,}", f"- Raw findings: {len(findings):,}",
           f"- Findings marked for review as possible false positives: {summary['fp_candidates']:,}",
           "- Important: candidates are not confirmed false positives; human adjudication is required.", "", "## Scanner positive samples", ""]
    lines += [f"- {s}: {summary['scanner_positive_samples'][s]:,} / {len(rows):,}" for s in SCANNERS]
    lines += ["", "## Cross-scanner agreement", "", f"- Two or more scanners positive: {summary['two_or_more_positive_samples']:,}",
              f"- All five positive: {summary['five_tool_positive_samples']:,}", f"- Exactly one scanner positive: {summary['isolated_positive_samples']:,}", "",
              "Review `false_positive_candidates.csv` before treating any finding as a scanner false positive."]
    (a.output/'REPORT.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps(summary,indent=2,ensure_ascii=False))
if __name__=='__main__': main()
