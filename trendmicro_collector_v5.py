"""Test-only conservative product/CVE mapping. Never publishes production data."""
import argparse, json, re, zipfile, subprocess, sys, csv
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from email.utils import format_datetime
import xml.etree.ElementTree as ET
from trendmicro_collector_v3 import parse, header, match_groups
from trendmicro_collector_v4 import classify

# Only explicit CVE headings and explicit product wording; no article-wide score propagation.
HEADING = re.compile(r'\b(CVE-\d{4}-\d{4,})\s*:', re.I)
VECTOR = re.compile(r'CVSS:([34]\.\d)/[^\s()]+\s*\((\d+(?:\.\d+)?)\)', re.I)
LABEL = re.compile(r'CVSS\s*v([34](?:\.\d)?)\s*:\s*(\d+(?:\.\d+)?)\s*:', re.I)
def severity(n): return 'CRITICAL' if n>=9 else 'HIGH' if n>=7 else 'MEDIUM' if n>=4 else 'LOW' if n>0 else 'NONE'
def mappings(r):
    # Narrow initial coverage: Apex One security bulletins with explicit affected and fixed tables.
    if not re.search(r'^SECURITY BULLETIN:.*Apex One',r['Title'],re.I): return []
    affected={}; fixed={}
    for table in r['Tables']:
        h=[header(x) for x in table[0]]
        if len(h)<2 or h[0]!='product': continue
        target=affected if h[1] in ('affected version','affected versions') else fixed if h[1] in ('updated version','updated versions','fixed version','fixed versions') else None
        if target is None: continue
        for row in table[1:]:
            if len(row)==len(h) and match_groups(row[0]) and row[1]: target[row[0]]=row[1]
    text=r['Summary'].split('Vulnerability Details',1)[-1]
    text=re.split(r'\b(?:Mitigating Factors|Acknowledgement|Related Bulletin\(s\))\b',text,maxsplit=1)[0]
    heads=list(HEADING.finditer(text)); out=[]
    for i,m in enumerate(heads):
        block=text[m.end():heads[i+1].start() if i+1<len(heads) else len(text)]
        scores=set((v,float(s)) for v,s in VECTOR.findall(block)+LABEL.findall(block) if 0<=float(s)<=10)
        if len(scores)!=1: continue
        version,score=next(iter(scores))
        # Explicit on-prem wording or management console with explicit SaaS mitigation.
        onprem=bool(re.search(r'Apex One\s*\(on-prem(?:ise)?\)',block,re.I) or (re.search(r'Apex One management console',block,re.I) and re.search(r'SaaS versions.*?already been mitigated',block,re.I)))
        both=bool(re.search(r'Apex One/SEP agent',block,re.I))
        if re.search(r'not (?:affected|vulnerable|impacted)',block,re.I): continue
        for p,a in affected.items():
            saas=bool(re.search(r'as a service|SaaS|Vision One',p,re.I))
            if not ((onprem and not saas) or both): continue
            if saas and re.search(r'no customer action|required.*?mitigated|already been mitigated',block,re.I): continue
            if p not in fixed: continue
            row={'Product':p,'CVE':m[1].upper(),'CVSS':score,'CVSSVersion':version,'Severity':severity(score),'AffectedVersion':a,'FixedVersion':fixed[p],'Evidence':block.strip(),'VersionScope':'advisory-level product table, not per-CVE','CandidateEligible':score>=7}
            if row not in out: out.append(row)
    return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--offline-zip',type=Path);args=ap.parse_args()
    if args.offline_zip:
        with zipfile.ZipFile(args.offline_zip) as z:
            names=z.namelist(); name=next(n for n in names if n.endswith('/trendmicro_v3_debug.json') or n=='trendmicro_v3_debug.json'); old=json.loads(z.read(name)); pages={r['AdvisoryKey']:z.read(next(n for n in names if n.split('/')[-1]==r['AdvisoryKey']+'.html')) for r in old['Advisories']}
    else:
        subprocess.run([sys.executable,'trendmicro_collector_v3.py','--limit','20'],check=True)
        root=Path('trendmicro_v3_results');old=json.loads((root/'trendmicro_v3_debug.json').read_text());pages={r['AdvisoryKey']:(root/(r['AdvisoryKey']+'.html')).read_bytes() for r in old['Advisories']}
    assert len(pages)==len(old['Advisories'])==20
    out=Path('trendmicro_v5_results');out.mkdir(exist_ok=True); results=[]
    rss=ET.Element('rss',version='2.0');channel=ET.SubElement(rss,'channel')
    for k,v in [('title','Trend Micro TEST ONLY'),('link','https://success.trendmicro.com/en-US/vulnerability-response/'),('description','Non-production candidate advisories')]: ET.SubElement(channel,k).text=v
    for raw in old['Advisories']:
        r=classify(parse(raw,pages[raw['AdvisoryKey']])); rows=mappings(r); eligible=[x for x in rows if x['CandidateEligible']];r.update(ProductCVEMappings=rows,CandidateEligible=bool(eligible),ProductionEligible=False,ConfirmedProductCVSS=max((x['CVSS'] for x in rows),default=None),ConfirmedProductSeverity=severity(max(x['CVSS'] for x in rows)) if rows else None);results.append(r)
        if not eligible: continue
        uniq=lambda xs:list(dict.fromkeys(xs))
        score=max(x['CVSS'] for x in eligible)
        data={k:r.get(k) for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated','CSAFURL')};data.update(CVE=uniq(x['CVE'] for x in eligible),CVSS=score,Severity=severity(score),AffectedProduct=uniq(x['Product'] for x in eligible),AffectedVersions=uniq(x['Product']+': '+x['AffectedVersion'] for x in eligible),FixedVersion=uniq(x['Product']+': '+x['FixedVersion'] for x in eligible),Summary='TEST ONLY: partial product/CVE mapping; see official advisory.',ImpactStatus='AFFECTED',ProductionEligible=False,ProductCVEMappings=eligible)
        item=ET.SubElement(channel,'item')
        for k,v in [('title','[TEST] '+r['Title']),('link',r['URL']),('guid',r['URL']),('description',json.dumps(data,ensure_ascii=False)),('pubDate',format_datetime(datetime.fromisoformat(r['OriginalPublishedDate']).replace(tzinfo=timezone.utc)))]: ET.SubElement(item,k).text=v
    report={'CollectorVersion':'5.0-test','Succeeded':len(results),'CandidateCount':sum(r['CandidateEligible'] for r in results),'ProductionCount':0,'Advisories':results}
    (out/'trendmicro_v5_debug.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8');ET.ElementTree(rss).write(out/'trendmicro_enriched_test.xml',encoding='utf-8',xml_declaration=True)
    with (out/'trendmicro_v4_v5_comparison.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['Advisory','V4Impact','V4Severity','MappedPairs','CandidateCVSS','CandidateEligible','ProductionEligible']);w.writerows([r['AdvisoryKey'],r['ImpactStatus'],r['V3Severity'],len(r['ProductCVEMappings']),r['ConfirmedProductCVSS'],r['CandidateEligible'],False] for r in results)
    print('Processed',len(results),'candidates',report['CandidateCount'],'production',0)
if __name__=='__main__': main()
