"""Test-only evidence extraction. No production output or automatic eligibility."""
import argparse, json, re, time, zipfile
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from trendmicro_collector_v2 import groups, unique, BASE

CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
SCORE = r'(?:10(?:\.0)?|[0-9](?:\.\d+)?)(?![\d./])'
CVSS = re.compile(r'\bCVSS\s*(?:v?\s*[:]?\s*(?P<version>[234](?:\.\d+)?)(?![\d.]))?\s*(?:base\s*)?(?:score(?:s|\(s\))?)?\s*[:–—-]?\s*(?P<score>'+SCORE+r')|\bCVSS:(?P<vectorversion>[234]\.\d+)/[^\s()]+\s*\((?P<vectorscore>'+SCORE+r')', re.I)
NEG = re.compile(r'\bnot (?:affected|impacted|vulnerable)\b',re.I)
POS = re.compile(r'\b(?:impacted|affected|vulnerable)\b',re.I)

def clean(s): return ' '.join(s.split())
def header(s): return re.sub(r'[^a-z0-9 ]','',s.lower().replace('(s)','s')).strip()
def match_groups(s): return groups(s.replace('TrendAI Vision One','Vision One').replace('Trend Email Security','Trend Micro Email Security'))
def parse(record,page):
    soup=BeautifulSoup(page,'html.parser')
    node=soup.select_one('.knowledge-article') or soup.select_one('.article-middle__summary')
    if not node: raise ValueError('Missing article content')
    nodes=[node]+[n for n in soup.select('.article-middle__summary') if n is not node]
    text=clean(' '.join(unique([n.get_text(' ',strip=True) for n in nodes])))
    if not text: raise ValueError('Empty article')
    tables=[]; affected=[]; fixed=[]; products=[]; impacts=[]; scores=[]
    def impact(product,status,evidence):
        if match_groups(product):
            obj={'Product':product,'Groups':match_groups(product),'Status':status,'Evidence':evidence,'CVE':None}
            if obj not in impacts: impacts.append(obj)
    for table in node.find_all('table'):
        rows=[[clean(c.get_text(' / ',strip=True)) for c in tr.find_all(['td','th'],recursive=False)] for tr in table.find_all('tr')]
        rows=[r for r in rows if r]
        if not rows or rows in tables: continue
        tables.append(rows); h=[header(x) for x in rows[0]]
        pi=next((i for i,x in enumerate(h) if x in ('product','products','product name','affected product','affected products','impacted products','trendai product','trend micro product')),None)
        ai=next((i for i,x in enumerate(h) if x in ('affected version','affected versions','vulnerable version','vulnerable versions')),None)
        fi=next((i for i,x in enumerate(h) if x in ('updated version','updated versions','fixed version','fixed versions','minimum fixed version','patched')),None)
        si=next((i for i,x in enumerate(h) if x.startswith('current status')),None)
        if pi is None: continue
        for row in rows[1:]:
            if len(row)!=len(h): continue
            p=row[pi]
            if not match_groups(p): continue
            if ai is not None and row[ai] and not NEG.search(row[ai]) and row[ai].lower() not in ('n/a','none','-','not applicable'):
                products.append(p); affected.append(p+': '+row[ai]); impact(p,'AFFECTED_CANDIDATE',' | '.join(row))
            if fi is not None and row[fi] and row[fi].lower() not in ('n/a','none','-','not applicable'):
                fixed.append(p+': '+row[fi]); impact(p,'FIX_AVAILABLE_CANDIDATE',' | '.join(row))
            if si is not None:
                status=row[si]; neg=NEG.search(status); pos=POS.search(NEG.sub('',status)); other=re.search(r'fixed|investigat|evaluat|planned',status,re.I)
                label='NOT_AFFECTED_CANDIDATE' if neg and not pos and not other else 'AFFECTED_CANDIDATE' if pos and not neg and not other else 'REVIEW_REQUIRED'
                impact(p,label,status)
    # Narrow, explicit TippingPoint prose pattern; do not generalize to other products.
    for m in re.finditer(r'exists within TPS\s+([\d.,\s]+(?:and\s+[\d.]+)?)\s+TOS versions',text,re.I):
        p='TippingPoint TPS'; products.append(p); affected.append(p+': '+clean(m[1])); impact(p,'AFFECTED_CANDIDATE',m[0])
    # Preserve paragraph evidence; negative statements are not global exclusions.
    for p in node.find_all(['p','li']):
        t=clean(p.get_text(' ',strip=True))
        if match_groups(t) and NEG.search(t):
            impact(t.split(':',1)[0][:200],'REVIEW_REQUIRED',t)
    # Match scores in bounded text blocks. Only associate a CVE when exactly one occurs in the same block.
    blocks=unique([clean(x.get_text(' ',strip=True)) for n in nodes for x in [n]+n.find_all(['p','li','tr','h2','h3','h4','div']) if len(x.get_text(' ',strip=True))<=1800])
    for block in blocks:
        ids=unique([x.upper() for x in CVE.findall(block)])
        for m in CVSS.finditer(block):
            score=float(m['score'] or m['vectorscore']); version=m['version'] or m['vectorversion']
            tail=re.match(r'\s*[-–]\s*('+SCORE+r')',block[m.end():])
            if tail and float(tail[1])<=10: score=max(score,float(tail[1]))
            # A version token alone is not a score.
            if not version and re.fullmatch(r'CVSS\s*v?\s*[234](?:\.\d+)?',m[0],re.I): continue
            if not 0<=score<=10: continue
            obj={'Score':score,'Version':version,'CVE':ids[0] if len(ids)==1 else None,'Evidence':block}
            if obj not in scores: scores.append(obj)
    # All score values are article candidates, not confirmed product-specific ratings.
    maxscore=max((x['Score'] for x in scores),default=None)
    level=None if maxscore is None else 'CRITICAL' if maxscore>=9 else 'HIGH' if maxscore>=7 else 'MEDIUM' if maxscore>=4 else 'LOW' if maxscore>0 else 'NONE'
    return {**{k:record.get(k) for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated','KBID')},'CVE':sorted(set(x.upper() for x in CVE.findall(text))), 'CVSS':maxscore,'Severity':level,'SeveritySource':'article score candidate' if level else None,'CVSSEvidence':scores,'AffectedProduct':unique(products) or None,'AffectedVersions':unique(affected) or None,'FixedVersion':unique(fixed) or None,'ImpactEvidence':impacts,'ImpactStatus':'REVIEW_REQUIRED','MatchedProductGroups':match_groups(record['Title']+' '+text),'ProductionEligible':False,'Tables':tables,'Summary':text,'Source':'Trend Micro PSIRT','CSAFURL':None}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--offline-zip',type=Path); ap.add_argument('--limit',type=int,default=20,choices=range(1,21)); args=ap.parse_args()
    out=Path('trendmicro_v3_results'); out.mkdir(exist_ok=True); results=[]; errors=[]
    if args.offline_zip:
        with zipfile.ZipFile(args.offline_zip) as z:
            old=json.loads(z.read('trendmicro_v2_debug.json')); records=old['Advisories']; index=old['IndexCount']
            for r in records:
                try: results.append(parse(r,z.read(r['AdvisoryKey']+'.html')))
                except Exception as e: errors.append({'AdvisoryKey':r['AdvisoryKey'],'Error':str(e)})
    else:
        from trendmicro_collector import fetch_index,extract_advisories
        all_records=extract_advisories(fetch_index()); index=len(all_records); by_id={r['AdvisoryKey']:r for r in all_records}
        seeds=['KA-0011637','KA-0024778','KA-0024708','KA-0011997','KA-0025138','KA-0024925']; records=[by_id[k] for k in unique([k for k in seeds if k in by_id]+list(by_id))[:args.limit]]
        with requests.Session() as session:
            session.headers['User-Agent']='TrendMicro-Advisory-Collector/3.0-test'
            for r in records:
                k=r['AdvisoryKey']
                try:
                    response=session.get(BASE+k,timeout=45); response.raise_for_status()
                    if urlparse(response.url).hostname!='success.trendmicro.com' or k.lower() not in urlparse(response.url).path.lower(): raise ValueError('Unexpected URL')
                    (out/(k+'.html')).write_text(response.text,encoding='utf-8'); results.append(parse(r,response.text))
                except Exception as e:
                    errors.append({'AdvisoryKey':k,'Error':str(e)})
                    if isinstance(e,requests.HTTPError) and e.response is not None and e.response.status_code in (403,429): break
                time.sleep(2)
    report={'CollectorVersion':'3.0-test','GeneratedAt':datetime.now(timezone.utc).isoformat(),'IndexCount':index,'RequestedIDs':[r['AdvisoryKey'] for r in records],'Succeeded':len(results),'Errors':errors,'Advisories':results}
    (out/'trendmicro_v3_debug.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
    print('Succeeded:',len(results),'Errors:',errors)
    if not records or errors or len(results)!=len(records): raise SystemExit('Incomplete sample')
if __name__=='__main__': main()
