"""Test-only impact evidence classifier. Requires V1/V2/V3 for live collection."""
import argparse, json, csv, re, zipfile, subprocess, sys
from pathlib import Path
from collections import Counter
from trendmicro_collector_v3 import parse, match_groups

NEG = re.compile(r'\bnot (?:affected|impacted|vulnerable)\b', re.I)
POS = re.compile(r'\b(?:affected|impacted|vulnerable)\b', re.I)

def classify(r):
    evidence=[]
    def add(product,status,text,cves=None):
        e={'Product':product,'Groups':match_groups(product),'Status':status,'Evidence':text,'CVE':cves or []}
        if e not in evidence: evidence.append(e)
    title=r['Title']; text=r['Summary']
    for table in r['Tables']:
        h=[x.lower() for x in table[0]]
        if len(h)<2 or not ('product' in h[0]): continue
        for row in table[1:]:
            if len(row)!=len(h) or not match_groups(row[0]): continue
            p,s=row[:2]; s=re.sub(r'\bI\s*/\s*mpacted\b','Impacted',s,flags=re.I)
            if h[1].startswith('current status'):
                if NEG.match(s.strip()) and not POS.search(NEG.sub('',s).split(' / ')[0]): status='NOT_AFFECTED'
                elif re.match(r'impacted\b',s,re.I): status='AFFECTED'
                elif re.match(r'(fixed|addressed|final fix)',s,re.I): status='FIX_REPORTED'
                elif re.search(r'\bimpacted\b',NEG.sub('',s),re.I): status='REVIEW_REQUIRED'
                elif re.search(r'investigat',s,re.I): status='UNDER_INVESTIGATION'
                else: status='REVIEW_REQUIRED'
                add(p,status,s)
            elif h[1].startswith('affected version') and s and not NEG.search(s) and s.lower() not in ('n/a','none','-'): add(p,'AFFECTED',s)
    for e in r['ImpactEvidence']:
        if e['Status']=='AFFECTED_CANDIDATE' and e['Product']=='TippingPoint TPS': add(e['Product'],'AFFECTED',e['Evidence'],r['CVE'] if len(r['CVE'])==1 else [])
    if re.search(r'patches for products that utilize either the Virus Scan API',text,re.I): add('Scan Engines VSAPI / ATSE','AFFECTED','Vendor reports patches for products using VSAPI or ATSE.',r['CVE'])
    if re.search(r'tech(?:nical|incal) impact statement',title,re.I):
        for block in re.split(r'(?=\bCVE-\d{4}-\d{4,}\s*:)',text.split(' Summary ')[0]):
            ids=re.findall(r'\bCVE-\d{4}-\d{4,}\b',block)
            for m in re.finditer(r'(Deep Security/SWP|Deep Security Agent \(DSA\)|Endpoint Basecamp|Basecamp|Endpoint Sensor)\s*:',block,re.I):
                s=block[m.end():]; s=re.split(r'(?:Deep Security/SWP|Deep Security Agent \(DSA\)|Endpoint Basecamp|Basecamp|Endpoint Sensor)\s*:',s,maxsplit=1,flags=re.I)[0]
                p=m[1]; status='NOT_AFFECTED' if NEG.search(s) else 'AFFECTED' if re.search(r'\bis affected by this vulnerability\b',s,re.I) else 'REVIEW_REQUIRED'
                add(p,status,s.strip(),ids[:1])
    if 'information only bulletin' in title.lower() and re.search(r'no action is required',text,re.I): status='HISTORICAL_RESOLVED'
    elif any(e['Status']=='AFFECTED' and e['Groups'] for e in evidence): status='AFFECTED'
    elif evidence and all(e['Status']=='NOT_AFFECTED' for e in evidence) and not re.search(r'updated the (?:Go toolchain|affected component) to a fixed version',text,re.I): status='NOT_AFFECTED'
    elif not evidence and re.search(r'protection and detection|detection rules|protection against',text,re.I) and 'security alert' in title.lower(): status='PROTECTION_ONLY'
    else: status='REVIEW_REQUIRED'
    return {**r,'V3Severity':r['Severity'],'ImpactStatus':status,'V4ImpactEvidence':evidence,'ProductionEligible':False,'ConfirmedProductCVSS':None,'ConfirmedProductSeverity':None}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--offline-zip',type=Path); args=ap.parse_args()
    out=Path('trendmicro_v4_results'); out.mkdir(exist_ok=True)
    if args.offline_zip:
        with zipfile.ZipFile(args.offline_zip) as z:
            old=json.loads(z.read('trendmicro_v3_debug.json')); results=[classify(parse(r,z.read(r['AdvisoryKey']+'.html'))) for r in old['Advisories']]
    else:
        subprocess.run([sys.executable,'trendmicro_collector_v3.py','--limit','20'],check=True)
        root=Path('trendmicro_v3_results'); old=json.loads((root/'trendmicro_v3_debug.json').read_text()); results=[classify(parse(r,(root/(r['AdvisoryKey']+'.html')).read_bytes())) for r in old['Advisories']]
    assert len(results)==len(old['RequestedIDs'])==20 and len({r['AdvisoryKey'] for r in results})==20
    report={'CollectorVersion':'4.0-test','Succeeded':len(results),'Counts':dict(Counter(r['ImpactStatus'] for r in results)),'Advisories':results}
    (out/'trendmicro_v4_debug.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    with (out/'trendmicro_v3_v4_comparison.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(['AdvisoryKey','Title','V3Severity','V3Impact','V4Impact','Evidence','ProductionEligible']); w.writerows([r['AdvisoryKey'],r['Title'],r['V3Severity'],'REVIEW_REQUIRED',r['ImpactStatus'],json.dumps(r['V4ImpactEvidence'],ensure_ascii=False),False] for r in results)
    print(report['Counts'])
    for r in results: print(r['AdvisoryKey'],r['V3Severity'],r['ImpactStatus'])
if __name__=='__main__': main()
