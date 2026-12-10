"""Standalone TEST collector. No publishing. Candidate evidence is not independent truth."""
import argparse, json, re, hashlib, zipfile, time, csv
from pathlib import Path
from datetime import datetime, timezone
from email.utils import format_datetime
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import urlsplit
import requests
from bs4 import BeautifulSoup

BASE='https://success.trendmicro.com/en-US/solution/'
CVE=re.compile(r'\bCVE-\d{4}-\d{4,}\b',re.I)
ALIASES={'Vision One / XDR':r'vision one|\bxdr\b|service gateway|(?:endpoint )?basecamp|endpoint sensor','Apex One / SaaS':r'apex one|standard endpoint protection|\bSEP\b','Deep Security':r'deep security|\bDS[AMR]\b','Server & Workload Protection':r'server\s*(?:&|and)\s*workload protection|\bSWP\b|endpoint & workload security','DDI':r'deep discovery inspector|\bDDI\b','DDEI':r'deep discovery email inspector|\bDDEI\b','DDAN / DDA':r'deep discovery analy[sz]+[ey]*r|deep discovery analzyer|\bDDAN?\b','DDD':r'deep discovery director|\bDDD\b','TMES':r'(?:trend(?: micro|ai)? )email security|\bTMES\b','IMSVA / IMSS':r'interscan messaging security|\bIMSVA\b|\bIMSS\b','TippingPoint / SMS':r'tippingpoint|\bSMS\b|\bTPS\b','ZTSA':r'zero trust secure access|\bZTSA\b','Scan Engines':r'virus scan api|advanced threat scan engine|\bVSAPI\b|\bATSE\b|scan engines?'}
NEG=re.compile(r'\bnot\s+(?:also\s+)?(?:affected|impacted|vulnerable|susceptible)\b',re.I)
POS=re.compile(r'\b(?:is|are|was|were)\s+(?:directly\s+)?(?:affected|impacted|vulnerable)\b|\bcould allow\b|^impacted\b|^affected\b',re.I)
SCORE=re.compile(r'CVSS\s*v?([34](?:\.\d)?)?\s*:\s*(10(?:\.0)?|[0-9](?:\.\d+)?)\b|CVSS:([34]\.\d)/[^\s()]+\s*\((10(?:\.0)?|[0-9](?:\.\d+)?)\)',re.I)
def norm(s):return ' '.join(s.replace('\u200b','').split())
def text(n):return norm(n.get_text(' ',strip=True))
def ids(s):return sorted(set(x.upper() for x in CVE.findall(s)))
def groups(s):return [k for k,v in ALIASES.items() if re.search(v,s,re.I)]
def severity(s):return 'UNKNOWN' if s is None else 'CRITICAL' if s>=9 else 'HIGH' if s>=7 else 'MEDIUM' if s>=4 else 'LOW' if s>0 else 'NONE'
def scores_old(s):
 return [dict(Version=m[1] or m[3],Score=float(m[2] or m[4]),Evidence=m[0]) for m in SCORE.finditer(s) if 0<=float(m[2] or m[4])<=10]
def dump(p,d):p.write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding='utf-8')
def read(z,name):
 matches=[n for n in z.namelist() if n.rsplit('/',1)[-1]==name]
 if len(matches)!=1:raise ValueError(f'Expected exactly one {name}')
 return z.read(matches[0])
def extract(meta,raw):
 soup=BeautifulSoup(raw,'html.parser')
 for n in soup.select('script,style,noscript'):n.decompose()
 nodes=soup.select('.knowledge-article,.article-middle__summary')
 if not nodes:raise ValueError('Missing vendor article containers')
 nodes=[n for n in nodes if not any(p is other for p in n.parents for other in nodes)]
 body=norm(' '.join(text(n) for n in nodes)); title=meta['Title']
 if len(body)<80:raise ValueError('Article body too short')
 allids=ids(title+' '+body); tables=[]; versions=[]; impact=[]; candidates=[]; exclusions=[]
 for n in nodes:
  for t in n.find_all('table'):
   rows=[[text(c) for c in tr.find_all(['td','th'],recursive=False)] for tr in t.find_all('tr')];rows=[r for r in rows if r]
   if not rows or rows in tables:continue
   tables.append(rows);h=[x.lower() for x in rows[0]]
   if not h or not re.search(r'product',h[0]):continue
   for row in rows[1:]:
    if len(row)<2 or not groups(row[0]):continue
    for i,col in enumerate(h[1:],1):
     if i>=len(row) or not row[i]:continue
     val=row[i]; kind='Affected' if 'affected version' in col or 'impacted version' in col else 'Fixed' if re.search(r'(fixed|updated|patched) version',col) else None
     if kind and not NEG.search(val):versions.append(dict(Product=row[0],Kind=kind,Version=val,Scope='product/advisory',Evidence=row))
     if 'status' in col:
      neg=bool(NEG.search(val));pos=bool(POS.search(NEG.sub('',val)))
      status='MIXED' if neg and pos else 'NOT_AFFECTED' if neg else 'AFFECTED' if pos else 'REVIEW_REQUIRED'
      impact.append(dict(Product=row[0],Groups=groups(row[0]),Status=status,Evidence=val,CVE=ids(val)))
 # CVE headings, not incidental inline references. Stop before reference/mitigation sections.
 section=re.split(r'\b(?:Technical Analysis by CVE|Vulnerability Details(?: \(Windows\))?)\b',body,flags=re.I)
 detail=section[1] if len(section)>1 else body
 detail=re.split(r'\b(?:Additional Vulnerability Enhancements|Informational Vulnerability Details|Mitigating Factors|Acknowledg(?:e)?ments|References:)\b',detail,flags=re.I)[0]
 heads=list(re.finditer(r'\b(CVE-\d{4}-\d{4,})\s*:',detail,re.I))
 for i,m in enumerate(heads):
  b=detail[m.end():heads[i+1].start() if i+1<len(heads) else len(detail)]; c=m[1].upper(); sc=scores(b)
  # A named product and explicit impact in the same sentence are required. No title-wide CVSS propagation.
  for sentence in re.split(r'(?<=[.!?;])\s+',b):
   gs=groups(sentence)
   if not gs:continue
   neg=bool(NEG.search(sentence));pos=bool(POS.search(NEG.sub('',sentence)))
   if not (neg or pos):continue
   status='MIXED' if neg and pos else 'NOT_AFFECTED' if neg else 'AFFECTED'
   # Keep the original product sentence and group candidates; no deployment inference.
   candidate=dict(CVE=c,Groups=gs,Status=status,ProductEvidence=sentence,ScoreCandidates=sc,Scope='CVE block; product scope requires review')
   if candidate not in candidates:candidates.append(candidate)
   if status=='NOT_AFFECTED':exclusions.append(dict(CVE=c,Groups=gs,Reason='Explicit negative statement; scoped only',Evidence=sentence))
 # Review is intentionally inclusive. Never drop an advisory based solely on title or a partial negative.
 return dict(**{k:meta.get(k) for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated')},CVE=allids,Groups=groups(title+' '+body),Summary=body,Tables=tables,VersionEvidence=versions,ImpactEvidence=impact,MappingCandidates=candidates,ExclusionEvidence=exclusions,UnmappedCVE=allids,ProductCVEMappings=[],Review=True,ProductionEligible=False,SHA256=hashlib.sha256(raw).hexdigest())
def feed(path,records):
 root=ET.Element('rss',version='2.0');ch=ET.SubElement(root,'channel')
 for k,v in [('title','Trend Micro V10 TEST review'),('link',BASE),('description','TEST ONLY; no production approval')]:ET.SubElement(ch,k).text=v
 for r in records:
  d={k:r[k] for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated','CVE','ProductionEligible','ProductCVEMappings','MappingCandidates','VersionEvidence','ExclusionEvidence','UnmappedCVE')}
  d.update(CVSS=None,Severity='UNKNOWN',AffectedProduct=[],AffectedVersions=[],FixedVersion=[],CSAFURL=None,Summary='TEST ONLY: candidate evidence requires independent review',ImpactStatus='REVIEW_REQUIRED')
  item=ET.SubElement(ch,'item')
  for k,v in [('title','[TEST] '+r['Title']),('link',r['URL']),('guid',r['URL']),('description',json.dumps(d,ensure_ascii=False))]:ET.SubElement(item,k).text=v
  if r['OriginalPublishedDate']:ET.SubElement(item,'pubDate').text=format_datetime(datetime.fromisoformat(r['OriginalPublishedDate']).replace(tzinfo=timezone.utc))
 ET.ElementTree(root).write(path,encoding='utf-8',xml_declaration=True)
 for i in ET.parse(path).findall('./channel/item'):
  d=json.loads(i.findtext('description'));assert d['ProductionEligible'] is False and all(isinstance(d[k],list) for k in ('CVE','AffectedProduct','AffectedVersions','FixedVersion'))
def fetch(session,meta):
 key=meta['AdvisoryKey'];assert re.fullmatch(r'KA-\d+',key) and meta['URL']==BASE+key
 for attempt in range(3):
  try:
   with session.get(BASE+key,timeout=(10,30),allow_redirects=False,stream=True) as response:
    response.raise_for_status()
    if response.status_code!=200:raise ValueError(f'Unexpected HTTP {response.status_code}')
    if 'html' not in response.headers.get('Content-Type','').lower():raise ValueError('Not HTML')
    raw=bytearray()
    for chunk in response.iter_content(65536):
     raw.extend(chunk)
     if len(raw)>12_000_000:raise ValueError('HTML too large')
    return bytes(raw)
  except (requests.RequestException,ValueError) as e:
   if attempt==2:raise
   time.sleep(2**attempt)

# Numeric scores require an explicit CVSS label; version numbers alone are not scores.
SCORE10=re.compile(r"CVSS\s*(?:v?([234](?:\.\d)?)(?=\s|:))?\s*(?:Score(?:\(s\)|s)?\s*)?(?::\s*|\s+)(10(?:\.0)?|[0-9](?:\.\d+)?)(?![\d.])|CVSS:([34]\.\d)/[^\s()]+\s*\((10(?:\.0)?|[0-9](?:\.\d+)?)\)",re.I)
def scores(s):
 return [dict(Version=m[1] or m[3],Score=float(m[2] or m[4]),Evidence=m[0]) for m in SCORE10.finditer(s)]
def classify(r):
 title=r['Title']; body=r['Summary']; historical=bool(re.search(r'previously impacted product',body,re.I) and re.search(r'no action (?:is )?required|no customer action required',body,re.I))
 kind='HISTORICAL_SAAS' if historical else 'THIRD_PARTY_ALERT' if title.startswith('SECURITY ALERT:') else 'OUT_OF_SCOPE' if 'Apex Central (on-premise) January' in title else 'PRODUCT_REVIEW'
 mappings=[]
 # Only single-product affected-version bulletins with explicit vulnerability details.
 affected=[v for v in r['VersionEvidence'] if v['Kind']=='Affected']; fixed=[v for v in r['VersionEvidence'] if v['Kind']=='Fixed']
 detail=re.split(r'Vulnerability Details(?: \(Windows\))?',body,flags=re.I)
 if kind=='PRODUCT_REVIEW' and len(detail)>1:
  section=re.split(r'Mitigating Factors|Additional Vulnerability Enhancements|Informational Vulnerability Details|Acknowledg(?:e)?ment|External Reference',detail[1],flags=re.I)[0]
  heads=list(re.finditer(r'(CVE-\d{4}-\d{4,})\s*:',section,re.I))
  for i,m in enumerate(heads):
   block=section[m.start():heads[i+1].start() if i+1<len(heads) else len(section)]; c=m[1].upper(); sc=scores(block)
   for a in affected:
    g=groups(a['Product']); apex='Apex One / SaaS' in g; saas=bool(re.search(r'as a service|SaaS|SEP',a['Product']+' '+a['Version'],re.I))
    if apex:
     both=bool(re.search(r'Apex One/SEP agent',block,re.I)); onprem=bool(re.search(r'Apex One \(on-premise\)',block,re.I)); explicit=both or (onprem and not saas)
    else:explicit=len(affected)==1 and bool(set(g)&set(groups(block))) or len(affected)==1 and len(r['CVE'])==1
    if not explicit:continue
    fs=[v['Version'] for v in fixed if set(groups(v['Product']))&set(g) and (not apex or bool(re.search(r'as a service|SaaS|SEP',v['Product'],re.I))==saas)]
    vals={x['Score'] for x in sc}; score=next(iter(vals)) if len(vals)==1 else None
    mappings.append(dict(Product=a['Product'],CVE=c,Status='AFFECTED',CVSS=score,ScoreEvidence=sc,AffectedVersions=[a['Version']],FixedVersion=fs,Evidence=block,VersionEvidence=a['Evidence']))
 # Explicit negative evidence is kept as candidate, never used to suppress other products.
 r.update(Classification=kind,ProductCVEMappings=mappings,UnmappedCVE=sorted(set(r['CVE'])-{m['CVE'] for m in mappings}),Review=True,ProductionEligible=False)
 return r

def main():
 p=argparse.ArgumentParser();p.add_argument('--fixture',type=Path,required=True);p.add_argument('--out',type=Path,default=Path('trendmicro_v10_results'));a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(a.fixture) as z:
  assert z.testzip() is None
  meta=json.loads(read(z,'metadata.json')); truth=json.loads(read(z,'reference.json')); records=[]
  for m in meta:
   raw=read(z,m['AdvisoryKey']+'.html');r=classify(extract(m,raw));assert r['SHA256']==m['SHA256'];records.append(r)
 assert len(records)==len({r['AdvisoryKey'] for r in records})==40
 expected={(x['AdvisoryKey'],x['Product'],x['CVE']) for x in truth['PositivePairs']}; predicted={(r['AdvisoryKey'],m['Product'],m['CVE']) for r in records for m in r['ProductCVEMappings']}; scope=set(truth['FullyLabelledAdvisories']); measured={x for x in predicted if x[0] in scope}; cm=dict(TP=len(expected&measured),FP=len(measured-expected),FN=len(expected-measured));
 dump(a.out/'trendmicro_v10_debug.json',dict(Succeeded=len(records),ProductionCount=0,PartialReferenceMetrics=cm,MeasuredAdvisories=sorted(scope),UnmeasuredPredictions=len(predicted-measured),Advisories=records,FalsePositives=sorted(measured-expected),FalseNegatives=sorted(expected-measured)))
 feed(a.out/'trendmicro_review_test.xml',records);feed(a.out/'trendmicro_validated_test.xml',[])
 assert all(not r['ProductionEligible'] for r in records)
 print(cm, 'predictions',len(predicted),'records',len(records))
if __name__=='__main__':main()
