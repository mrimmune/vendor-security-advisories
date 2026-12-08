"""Offline, fail-closed regression harness. No production publishing."""
import argparse, csv, hashlib, json, re, zipfile
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET
from bs4 import BeautifulSoup
from datetime import datetime, timezone
from email.utils import format_datetime

CVE=re.compile(r'\bCVE-\d{4}-\d{4,}\b',re.I)
ALIASES={'Vision One / XDR':r'vision one|\bxdr\b|service gateway|endpoint basecamp|endpoint sensor','Apex One / SaaS':r'apex one|standard endpoint protection|\bSEP\b','Deep Security':r'deep security|\bDS[AMR]\b','Server & Workload Protection':r'server\s*&\s*workload protection|\bSWP\b|endpoint & workload security','DDI':r'deep discovery inspector|\bDDI\b','DDEI':r'deep discovery email inspector|\bDDEI\b','DDAN / DDA':r'deep discovery analy[sz]+[ey]*r|\bDDAN?\b','DDD':r'deep discovery director|\bDDD\b','TMES':r'(?:trend(?: micro|ai)? )email security|\bTMES\b','IMSVA / IMSS':r'interscan messaging security|\bIMSVA\b|\bIMSS\b','TippingPoint / SMS':r'tippingpoint|\bSMS\b','ZTSA':r'zero trust secure access|\bZTSA\b','Scan Engines':r'virus scan api|advanced threat scan engine|\bVSAPI\b|\bATSE\b|scan engines?'}
def norm(s): return ' '.join(s.split())
def cell(c):
 for br in c.find_all('br'): br.replace_with(' / ')
 return norm(c.get_text()).replace('I / mpacted','Impacted')
def groups(s): return [k for k,v in ALIASES.items() if re.search(v,s,re.I)]
def ids(s): return sorted(set(x.upper() for x in CVE.findall(s)))
def sev(x): return 'CRITICAL' if x>=9 else 'HIGH' if x>=7 else 'MEDIUM' if x>=4 else 'LOW' if x>0 else 'NONE'
def extract(meta,raw):
 soup=BeautifulSoup(raw,'html.parser'); node=soup.select_one('.knowledge-article') or soup.select_one('.article-middle__summary')
 if not node: raise ValueError('Missing article')
 text=norm(node.get_text(' ',strip=True)); tables=[]
 for t in node.find_all('table'):
  rows=[[cell(c) for c in tr.find_all(['td','th'],recursive=False)] for tr in t.find_all('tr')]; rows=[r for r in rows if r]
  if rows and rows not in tables: tables.append(rows)
 evidence=[]; mappings=[]; scores=[]
 def add(p,status,e,cves=None):
  evidence.append(dict(Product=p,Groups=groups(p),Status=status,Evidence=e,CVE=cves or []))
 for t in tables:
  if len(t[0])<2:continue
  h=[x.lower() for x in t[0]]
  if 'current status' in h[1]:
   for row in t[1:]:
    if len(row)<2:continue
    p,s=row[:2]; low=s.lower(); neg=bool(re.search(r'not\s+(?:impacted|affected|vulnerable)',low)); pos=bool(re.search(r'\b(?:impacted|affected)\b',re.sub(r'not\s+(?:impacted|affected|vulnerable)','',low)))
    status='MIXED' if neg and pos else 'AFFECTED' if pos else 'NOT_AFFECTED' if neg else 'UNDER_INVESTIGATION' if 'investigat' in low else 'FIX_REPORTED' if re.search(r'fixed|patch|\bcp\b',low) else 'REVIEW_REQUIRED'
    add(p,status,s)
  elif h[0]=='product' and 'affected version' in h[1]:
   for row in t[1:]:
    if len(row)>1:add(row[0],'AFFECTED',row[1])
  elif h==['attribute','value']:
   c=ids(' '.join(x[1] for x in t[1:] if len(x)==2 and 'cve' in x[0].lower()))
   for x in t[1:]:
    if len(x)==2 and 'cvss' in x[0].lower():
     m=re.match(r'(10(?:\.0)?|[0-9](?:\.\d+)?)\b',x[1]);
     if m and len(c)==1:scores.append(dict(CVE=c[0],Label=x[0],Score=float(m[1]),Scope='component',Evidence=x[1]))
 # Explicit CVE blocks in native product bulletins only; no article-wide propagation.
 body=text.split('Vulnerability Details',1)[-1].split('Mitigating Factors',1)[0]
 heads=list(re.finditer(r'\b(CVE-\d{4}-\d{4,})\s*:',body,re.I))
 for i,m in enumerate(heads):
  b=body[m.end():heads[i+1].start() if i+1<len(heads) else len(body)]
  if len(b)>2500:continue
  for v,s in re.findall(r'CVSS\s*v([34](?:\.\d)?)\s*:\s*(\d+(?:\.\d+)?)\s*:',b,re.I)+re.findall(r'CVSS:([34]\.\d)/[^\s()]+\s*\((\d+(?:\.\d+)?)\)',b,re.I):
   if not 0<=float(s)<=10:continue
   if re.search(r'^SECURITY BULLETIN:.*Apex One',meta['Title'],re.I):
    p=None
    if re.search(r'Apex One management console',b,re.I) and re.search(r'already been mitigated',b,re.I):p='Apex One (on-prem)'
    elif re.search(r'Apex One \(on-prem(?:ise)?\)',b,re.I):p='Apex One (on-prem)'
    elif re.search(r'Apex One \(mac\) agent',b,re.I):p='Apex One (Mac)'
    elif re.search(r'Apex One/SEP agent',b,re.I):p='Apex One/SEP agent (deployment unspecified)'
    elif re.search(r'Apex One agent',b,re.I):p='Apex One agent (deployment unspecified)'
    if p and not re.search(r'not (?:affected|vulnerable|impacted)',b,re.I):mappings.append(dict(Product=p,CVE=m[1].upper(),CVSS=float(s),CVSSVersion=v,Evidence=b,Severity=sev(float(s))))
 # Conservative review routing; only explicit protection-only titles and historical SaaS notices excluded.
 title=meta['Title']; historical=bool(re.search(r'^INFORMATION ONLY BULLETIN',title,re.I) and 'No action is required' in text and 'resolved' in text)
 protection=bool(re.search(r'^SECURITY ALERT:',title,re.I) and not any(e['Status'] in ('AFFECTED','MIXED') for e in evidence))
 # Negative technical statements remain in review: absence of other affected components not proven.
 review=not (historical or protection)
 return {**{k:meta.get(k) for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated')},'CVE':ids(text),'Groups':groups(title+' '+text),'Evidence':evidence,'ComponentScores':scores,'ProductCVEMappings':mappings,'Review':review,'Validated':bool(mappings),'ProductionEligible':False,'SHA256':hashlib.sha256(raw).hexdigest(),'Summary':text,'Tables':tables}
def rss(path,records,validated):
 root=ET.Element('rss',version='2.0');ch=ET.SubElement(root,'channel')
 for k,v in [('title','Trend Micro V7 TEST '+('validated partial mappings' if validated else 'review')),('link','https://success.trendmicro.com/'),('description','TEST ONLY; never connect to production')]:ET.SubElement(ch,k).text=v
 for r in records:
  m=r['ProductCVEMappings'] if validated else []; score=max((x['CVSS'] for x in m),default=None)
  data={k:r[k] for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated')};data.update(CVE=sorted({x['CVE'] for x in m}) if validated else r['CVE'],CVSS=score,Severity=sev(score) if score is not None else 'UNKNOWN',AffectedProduct=sorted({x['Product'] for x in m}),AffectedVersions=[],FixedVersion=[],CSAFURL=None,Summary='TEST ONLY; partial evidence; see vendor',ProductionEligible=False,ProductCVEMappings=m,ImpactStatus='AFFECTED' if validated else 'REVIEW_REQUIRED')
  item=ET.SubElement(ch,'item')
  for k,v in [('title','[TEST] '+r['Title']),('link',r['URL']),('guid',r['URL']),('description',json.dumps(data,ensure_ascii=False))]:ET.SubElement(item,k).text=v
  if r['OriginalPublishedDate']:
   dt=datetime.fromisoformat(r['OriginalPublishedDate']);ET.SubElement(item,'pubDate').text=format_datetime(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))
 ET.ElementTree(root).write(path,encoding='utf-8',xml_declaration=True)
def main():
 p=argparse.ArgumentParser();p.add_argument('--offline-zip',required=True,type=Path);p.add_argument('--ground-truth',required=True,type=Path);p.add_argument('--out',type=Path,default=Path('trendmicro_v7_results'));a=p.parse_args();a.out.mkdir(exist_ok=True)
 gt=json.loads(a.ground_truth.read_text()); results=[]
 with zipfile.ZipFile(a.offline_zip) as z:
  assert z.testzip() is None
  read=lambda name:z.read(next(n for n in z.namelist() if n.rsplit('/',1)[-1]==name))
  old=json.loads(read('trendmicro_v3_debug.json'))
  for r in old['Advisories']:results.append(extract(r,read(r['AdvisoryKey']+'.html')))
 assert len(results)==len({r['AdvisoryKey'] for r in results})==20
 assert set(gt)=={r['AdvisoryKey'] for r in results}
 counts=Counter(); rows=[]
 for r in results:
  g=gt[r['AdvisoryKey']];assert g['SHA256']==r['SHA256'],'Fixture changed'; assert norm(g['Evidence']).lower() in norm(r['Summary']).lower(),r['AdvisoryKey']
  expected=g['Review']; actual=r['Review']; label='TP' if expected and actual else 'FN' if expected else 'FP' if actual else 'TN';counts[label]+=1
  rows.append([r['AdvisoryKey'],g['Review'],actual,label,len(r['ProductCVEMappings']),g['Evidence']])
 rss(a.out/'trendmicro_validated_test.xml',[r for r in results if r['Validated']],True);rss(a.out/'trendmicro_review_test.xml',[r for r in results if r['Review']],False)
 report=dict(Succeeded=len(results),ReviewCount=sum(r['Review'] for r in results),ValidatedCount=sum(r['Validated'] for r in results),ProductionCount=0,ReviewConfusionMatrix=dict(counts),Advisories=results)
 (a.out/'trendmicro_v7_debug.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));
 with (a.out/'regression.csv').open('w',newline='',encoding='utf-8-sig') as f:w=csv.writer(f);w.writerow(['Advisory','ExpectedReview','ActualReview','Result','MappingCount','ReferenceEvidence']);w.writerows(rows)
 print({k:v for k,v in report.items() if k!='Advisories'})
 assert counts['FN']==0,'Review false negative'
if __name__=='__main__':main()
