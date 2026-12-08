"""Test-only Trend Micro advisory extraction; no production RSS."""
import argparse
import json
import re
import time
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup

BASE = 'https://success.trendmicro.com/en-US/solution/'
GROUPS = {
    'Vision One / XDR': r'\b(?:trend (?:micro )?vision one|vision one|xdr)\b',
    'Apex One': r'\bapex one\b',
    'Deep Security': r'\bdeep security\b',
    'Server & Workload Protection': r'\b(?:server (?:&|and) workload protection|swp)\b',
    'DDI': r'\b(?:deep discovery inspector|ddi)\b',
    'DDEI': r'\b(?:deep discovery email inspector|ddei)\b',
    'DDAN / DDA': r'\b(?:deep discovery analy[sz]er|ddan|dda)\b',
    'DDD': r'\b(?:deep discovery director|ddd)\b',
    'TMES': r'\b(?:trend micro email security|tmes)\b',
    'IMSVA / IMSS': r'\b(?:interscan messaging security|imsva|imss)\b',
    'TippingPoint / SMS': r'\b(?:tippingpoint|security management system)\b',
    'ZTSA': r'\b(?:zero trust secure access|ztsa)\b',
    'Scan Engines': r'\b(?:scan engines?|vsapi|atse)\b',
}

def unique(values):
    return list(dict.fromkeys(values))

def groups(text):
    return [k for k,v in GROUPS.items() if re.search(v,text,re.I)]

def norm(text):
    return ' '.join(text.lower().split())

def parse(record, page):
    soup = BeautifulSoup(page, 'html.parser')
    nodes = soup.select('.knowledge-article, .article-middle__summary')
    if not nodes:
        raise ValueError('Expected advisory content missing')
    # Multiple desktop/mobile copies may exist. Deduplicate evidence.
    text = '\n'.join(unique([n.get_text(' ', strip=True) for n in nodes]))
    cves = sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,}\b',text,re.I)))
    scores, severity = [], []
    for m in re.finditer(r'CVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:base\s*)?score(?:\(s\)|s)?\s*:\s*((?:10(?:\.0)?|[0-9](?:\.\d+)?)(?:\s*[-–,/]\s*(?:10(?:\.0)?|[0-9](?:\.\d+)?))*)',text,re.I):
        scores.extend(float(v) for v in re.findall(r'\d+(?:\.\d+)?',m[1]) if 0 <= float(v) <= 10)
    for m in re.finditer(r'Severity\s*(?:rating(?:\(s\)|s)?|level)?\s*:\s*((?:critical|high|medium|low|none)(?:\s*[-–,/ ]+\s*(?:critical|high|medium|low|none))*)',text,re.I):
        severity.extend(re.findall(r'critical|high|medium|low|none',m[1].upper(),re.I))
    tables, affected, fixed, products = [], [], [], []
    for node in nodes:
        for table in node.find_all('table'):
            rows = [[c.get_text(' / ',strip=True) for c in tr.find_all(['th','td'],recursive=False)] for tr in table.find_all('tr')]
            rows = [r for r in rows if r]
            if not rows or rows in tables: continue
            tables.append(rows)
            headers = [norm(x) for x in rows[0]]
            pi = next((i for i,h in enumerate(headers) if h in ('product','affected product','product name','affected products')),None)
            ai = next((i for i,h in enumerate(headers) if h in ('affected version','affected versions','vulnerable versions','vulnerable version')),None)
            fi = next((i for i,h in enumerate(headers) if h in ('updated version','updated versions','fixed version','fixed versions','solution','patch','minimum fixed version')),None)
            if pi is None: continue
            for row in rows[1:]:
                if len(row)!=len(headers): continue
                product = row[pi]
                if not groups(product): continue
                if ai is not None and row[ai] and norm(row[ai]) not in ('n/a','none','not affected','not applicable','-'):
                    products.append(product)
                    affected.append(product + ': ' + row[ai])
                if fi is not None and row[fi] and norm(row[fi]) not in ('n/a','none','-','not applicable'):
                    fixed.append(product + ': ' + row[fi])
    # These are candidates, not verified product-impact or per-CVE mappings.
    matched = groups(record['Title']+' '+text)
    score = max(scores,default=None)
    levels = ['NONE','LOW','MEDIUM','HIGH','CRITICAL']
    vendor_level = max((s.upper() for s in severity),key=levels.index,default=None)
    derived = None if score is None else ('CRITICAL' if score>=9 else 'HIGH' if score>=7 else 'MEDIUM' if score>=4 else 'LOW' if score>0 else 'NONE')
    return {**record,'CVE': [c.upper() for c in cves], 'CVSS': score,
            'Severity': vendor_level or derived,'SeveritySource': 'vendor label' if vendor_level else 'CVSS candidate' if derived else None,
            'AffectedProduct': unique(products) or None,'AffectedVersions': unique(affected) or None,
            'FixedVersion': unique(fixed) or None,'MatchedProductGroups': matched,
            'ImpactStatus': 'REVIEW_REQUIRED' if matched else 'NO_MATCH_REVIEW',
            'CVSSCandidates': sorted(set(scores)), 'SeverityCandidates': unique(severity),
            'Tables': tables,'Summary': text,'CSAFURL': None,'Source':'Trend Micro PSIRT',
            'ProductionEligible': False}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--limit',type=int,default=20,choices=range(1,21),metavar='1..20')
    args=ap.parse_args()
    from trendmicro_collector import fetch_index, extract_advisories
    records=extract_advisories(fetch_index())
    if not records: raise RuntimeError('No index records')
    by_id={r['AdvisoryKey']:r for r in records}
    # Deliberately include historical multi-product and third-party examples.
    seeds=['KA-0011637','KA-0024778','KA-0024708','KA-0011997','KA-0025138','KA-0024925']
    sample=unique([k for k in seeds if k in by_id]+list(by_id))[:args.limit]
    out=Path('trendmicro_v2_results'); out.mkdir(exist_ok=True)
    session=requests.Session(); session.headers['User-Agent']='TrendMicro-Advisory-Collector/2.0-test'
    results=[]; errors=[]
    for key in sample:
        try:
            response=session.get(BASE+key,timeout=45)
            response.raise_for_status()
            if urlparse(response.url).hostname!='success.trendmicro.com' or key.lower() not in urlparse(response.url).path.lower():
                raise ValueError('Unexpected final advisory URL')
            (out/(key+'.html')).write_text(response.text,encoding='utf-8')
            result=parse(by_id[key],response.text); results.append(result)
            print(key,result['ImpactStatus'],result['CVSS'])
        except (requests.RequestException,ValueError) as exc:
            errors.append({'AdvisoryKey':key,'Error':str(exc)})
            print(key,'ERROR',exc)
            if isinstance(exc,requests.HTTPError) and exc.response is not None and exc.response.status_code in (403,429): break
        time.sleep(2)
    report={'CollectorVersion':'2.0-test','GeneratedAt':datetime.now(timezone.utc).isoformat(),'IndexCount':len(records),'RequestedIDs':sample,'Succeeded':len(results),'Errors':errors,'Advisories':results}
    (out/'trendmicro_v2_debug.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
    if errors or len(results)!=len(sample): raise SystemExit('Incomplete sample; inspect artifact')

if __name__=='__main__': main()
