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
def scores(s):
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
 for k,v in [('title','Trend Micro V9 TEST review'),('link',BASE),('description','TEST ONLY; no production approval')]:ET.SubElement(ch,k).text=v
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
def main():
 p=argparse.ArgumentParser();p.add_argument('--fixture',type=Path,required=True);p.add_argument('--live',action='store_true');p.add_argument('--out',type=Path,default=Path('trendmicro_v9_results'));a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);(a.out/'html').mkdir(exist_ok=True)
 with zipfile.ZipFile(a.fixture) as z:
  assert z.testzip() is None
  manifest=json.loads(read(z,'holdout_manifest.json'))['Advisories'];baseline=json.loads(read(z,'trendmicro_v8_debug.json'))['Advisories'];gt=json.loads(read(z,'trendmicro_ground_truth_v7.json'));old=[]
  assert len(manifest)==len({r['AdvisoryKey'] for r in manifest})==20
  assert len(baseline)==len({r['AdvisoryKey'] for r in baseline})==20
  assert not {r['AdvisoryKey'] for r in manifest}&{r['AdvisoryKey'] for r in baseline}
  for m in baseline:
   raw=read(z,m['AdvisoryKey']+'.html');r=extract(m,raw);assert r['SHA256']==gt[r['AdvisoryKey']]['SHA256'];old.append(r)
 comparisons=[];cm=Counter()
 for r,b in zip(old,baseline):
  assert r['AdvisoryKey']==b['AdvisoryKey'];missing=sorted(set(b['CVE'])-set(r['CVE']));g=gt[r['AdvisoryKey']]['Review'];cm['TP' if g else 'FP']+=1
  comparisons.append(dict(AdvisoryKey=r['AdvisoryKey'],MissingBaselineCVE=missing,AddedCVE=sorted(set(r['CVE'])-set(b['CVE'])),CandidateCount=len(r['MappingCandidates']),VersionRows=len(r['VersionEvidence'])))
 new=[];errors=[]
 if a.live:
  with requests.Session() as s:
   s.headers['User-Agent']='VendorSecurityMonitor/9.0 (advisory research)'
   for m in manifest:
    try:
     raw=fetch(s,m);(a.out/'html'/ (m['AdvisoryKey']+'.html')).write_bytes(raw);new.append(extract(m,raw))
    except Exception as e:errors.append(dict(AdvisoryKey=m['AdvisoryKey'],Error=str(e)))
    time.sleep(1)
 feed(a.out/'trendmicro_review_test.xml',new if a.live else old);feed(a.out/'trendmicro_validated_test.xml',[])
 dump(a.out/'holdout_review_template.json',[dict(AdvisoryKey=r['AdvisoryKey'],SHA256=r['SHA256'],ExpectedReview=None,ProductCVEMappings=None,Exclusions=None,Reviewer=None,Evidence=None) for r in new])
 report=dict(CollectorVersion='9.0-test',RegressionCount=len(old),HoldoutRequested=20,HoldoutFetched=len(new),IndependentLabels=0,IndependentMetrics=None,ProductionCount=0,ValidatedCount=0,ReviewConfusionMatrix={k:cm[k] for k in ('TP','FP','FN','TN')},Comparisons=comparisons,Regression=old,Holdout=new,Errors=errors)
 dump(a.out/'trendmicro_v9_debug.json',report);print({k:v for k,v in report.items() if k not in ('Regression','Holdout','Comparisons')})
 assert not any(r['MissingBaselineCVE'] for r in comparisons),'CVE regression'
 assert not a.live or len(new)==20,'Incomplete holdout fetch; inspect errors'
if __name__=='__main__':main()
