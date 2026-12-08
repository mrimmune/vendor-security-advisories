"""Test-only enrichment. Requires V7 module and frozen V6 archive."""
import argparse, json, zipfile, re, csv, hashlib
from pathlib import Path
from collections import Counter
from bs4 import BeautifulSoup
import xml.etree.ElementTree as ET
from email.utils import format_datetime
from datetime import datetime, timezone
import trendmicro_collector_v7 as v7

def read(z,name):
    matches=[n for n in z.namelist() if n.rsplit('/',1)[-1]==name]
    if len(matches)!=1: raise ValueError(f'Expected one {name}: {matches}')
    return z.read(matches[0])

def enrich(meta,raw):
    r=v7.extract(meta,raw)
    soup=BeautifulSoup(raw,'html.parser')
    summary=' '.join(n.get_text(' ',strip=True) for n in soup.select('.article-middle__summary'))
    r['CVE']=v7.ids(r['Summary']+' '+summary+' '+r['Title'])
    versions=[]
    for table in r['Tables']:
        h=[x.lower() for x in table[0]]
        if len(h)<2 or h[0]!='product': continue
        kind='Affected' if 'affected version' in h[1] else 'Fixed' if 'updated version' in h[1] or 'fixed version' in h[1] else None
        if not kind: continue
        for row in table[1:]:
            if len(row)>1 and v7.groups(row[0]): versions.append(dict(Product=row[0],Kind=kind,Version=row[1],Scope='advisory product table',Evidence=row))
    r['VersionEvidence']=versions
    # Explicit negatives are scoped to individual products; never suppress entire advisory from one sentence.
    r['NegativeEvidence']=[s for s in re.split(r'(?<=[.!?;])\s+',r['Summary']) if re.search(r'not (?:affected|impacted|vulnerable)',s,re.I)]
    # Preserve V7 review routing, including uncertain negative advisories.
    # Mac informational section is not a current Windows remediation item.
    r['ProductCVEMappings']=[m for m in r['ProductCVEMappings'] if m['Product']!='Apex One (Mac)']
    r['Validated']=bool(r['ProductCVEMappings'])
    r['UnmappedCVE']=sorted(set(r['CVE'])-{m['CVE'] for m in r['ProductCVEMappings']})
    return r

def feed(path,records,validated):
    root=ET.Element('rss',version='2.0'); ch=ET.SubElement(root,'channel')
    for k,v in [('title','Trend Micro V8 TEST '+('partial mappings' if validated else 'review')),('link','https://success.trendmicro.com/'),('description','TEST ONLY - not approved for production')]: ET.SubElement(ch,k).text=v
    for r in records:
        m=r['ProductCVEMappings'] if validated else []; score=max((x['CVSS'] for x in m),default=None)
        products=sorted({x['Product'] for x in m}); ve=r['VersionEvidence']
        # Only exact product or explicit on-prem alias; no SaaS/agent inference.
        def match(p): return p in products or (p=='Apex One' and 'Apex One (on-prem)' in products and any(x['Product']==p and x['Kind']=='Affected' and 'on-prem' in x['Version'].lower() for x in ve))
        data={k:r[k] for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated')}
        data.update(CVE=sorted({x['CVE'] for x in m}) if validated else r['CVE'],CVSS=score,Severity=v7.sev(score) if score is not None else 'UNKNOWN',AffectedProduct=products,AffectedVersions=[x['Product']+' -> '+x['Version'] for x in ve if x['Kind']=='Affected' and match(x['Product'])],FixedVersion=[x['Product']+' -> '+x['Version'] for x in ve if x['Kind']=='Fixed' and match(x['Product'])],CSAFURL=None,Summary='TEST ONLY; versions at advisory/product scope; partial mappings',ProductionEligible=False,ProductCVEMappings=m,VersionEvidence=ve,UnmappedCVE=r['UnmappedCVE'])
        item=ET.SubElement(ch,'item')
        for k,v in [('title','[TEST] '+r['Title']),('link',r['URL']),('guid',r['URL']),('description',json.dumps(data,ensure_ascii=False))]: ET.SubElement(item,k).text=v
        if r['OriginalPublishedDate']: ET.SubElement(item,'pubDate').text=format_datetime(datetime.fromisoformat(r['OriginalPublishedDate']).replace(tzinfo=timezone.utc))
    ET.ElementTree(root).write(path,encoding='utf-8',xml_declaration=True)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--offline-zip',type=Path,required=True); p.add_argument('--ground-truth',type=Path,required=True); p.add_argument('--baseline',type=Path,required=True); p.add_argument('--discovery',type=Path); p.add_argument('--out',type=Path,default=Path('trendmicro_v8_results')); a=p.parse_args(); a.out.mkdir(exist_ok=True)
    gt=json.loads(a.ground_truth.read_text()); rows=[]
    with zipfile.ZipFile(a.offline_zip) as z:
        assert z.testzip() is None
        for meta in json.loads(read(z,'trendmicro_v3_debug.json'))['Advisories']:
            r=enrich(meta,read(z,meta['AdvisoryKey']+'.html')); assert r['SHA256']==gt[r['AdvisoryKey']]['SHA256']; rows.append(r)
    with zipfile.ZipFile(a.baseline) as z: old={r['AdvisoryKey']:r for r in json.loads(read(z,'trendmicro_v7_debug.json'))['Advisories']}
    assert len(rows)==len(old)==20 and set(old)==set(gt)=={r['AdvisoryKey'] for r in rows}
    counts=Counter(); comparison=[]
    for r in rows:
        k=r['AdvisoryKey']; g=gt[k]['Review']; actual=r['Review']; label='TP' if g and actual else 'FN' if g else 'FP' if actual else 'TN'; counts[label]+=1
        assert set(old[k]['CVE'])<=set(r['CVE']),k
        comparison.append(dict(Advisory=k,V7CVE=len(old[k]['CVE']),V8CVE=len(r['CVE']),AddedCVE=';'.join(sorted(set(r['CVE'])-set(old[k]['CVE']))),VersionRows=len(r['VersionEvidence']),ReviewResult=label,UnmappedCVE=';'.join(r['UnmappedCVE'])))
    valid=[r for r in rows if r['Validated']]; review=[r for r in rows if r['Review']]; feed(a.out/'trendmicro_validated_test.xml',valid,True); feed(a.out/'trendmicro_review_test.xml',review,False)
    for name,expected in [('validated',valid),('review',review)]:
        items=ET.parse(a.out/f'trendmicro_{name}_test.xml').findall('./channel/item'); assert len(items)==len(expected)
        for item in items:
            d=json.loads(item.findtext('description')); assert d['ProductionEligible'] is False and all(isinstance(d[k],list) for k in ('CVE','AffectedProduct','AffectedVersions','FixedVersion'))
    report=dict(Succeeded=len(rows),ReviewCount=len(review),ValidatedCount=len(valid),ProductionCount=0,ReviewConfusionMatrix=dict(counts),CVEAvailable=sum(bool(r['CVE']) for r in rows),Advisories=rows)
    (a.out/'trendmicro_v8_debug.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
    with (a.out/'regression.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=list(comparison[0])); w.writeheader(); w.writerows(comparison)
    if a.discovery:
        with zipfile.ZipFile(a.discovery) as z: candidates=json.loads(read(z,'trendmicro_discovery.json'))['Advisories']
        selected=[r for r in candidates if r['AdvisoryKey'] not in old][:20]; assert len(selected)==20
        (a.out/'holdout_manifest.json').write_text(json.dumps({'Status':'UNFETCHED_UNLABELLED','Advisories':selected},indent=2))
    print({k:v for k,v in report.items() if k!='Advisories'}); assert counts['FN']==0
if __name__=='__main__': main()
