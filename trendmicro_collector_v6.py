"""Test-only evidence mapping; component scores never become product scores."""
import argparse,json,re,zipfile,subprocess,sys,csv
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET
from datetime import datetime,timezone
from email.utils import format_datetime
from trendmicro_collector_v3 import parse,header
from trendmicro_collector_v4 import classify
from trendmicro_collector_v5 import mappings,severity
ALIASES={
'Vision One / XDR':r'vision one|\bxdr\b|service gateway', 'Apex One / SaaS':r'apex one|standard endpoint protection|\bSEP\b', 'Deep Security':r'deep security|\bDS[AMR]\b', 'Server & Workload Protection':r'server\s*&\s*workload protection|\bSWP\b|endpoint & workload security', 'DDI':r'deep discovery inspector|\bDDI\b', 'DDEI':r'deep discovery email inspector|\bDDEI\b', 'DDAN / DDA':r'deep discovery analy[sz]+[ey]*r|\bDDAN?\b', 'DDD':r'deep discovery director|\bDDD\b', 'TMES':r'(?:trend(?: micro|ai)? )email security|\bTMES\b', 'IMSVA / IMSS':r'interscan messaging security|\bIMSVA\b|\bIMSS\b', 'TippingPoint / SMS':r'tippingpoint|\bSMS\b', 'ZTSA':r'zero trust secure access|\bZTSA\b', 'Scan Engines':r'virus scan api|advanced threat scan engine|\bVSAPI\b|\bATSE\b|scan engines?'}
CVE=re.compile(r'\bCVE-\d{4}-\d{4,}\b',re.I)
def ids(s):return sorted(set(x.upper() for x in CVE.findall(s)))
def groups(s):
 g=[k for k,v in ALIASES.items() if re.search(v,s,re.I)]
 if len(g)>1 and 'Vision One / XDR' in g:g.remove('Vision One / XDR')
 return g

def analyze(r):
 rows=[]; title_ids=ids(r['Title']); text=r['Summary']; scope=title_ids or (r['CVE'] if len(r['CVE'])==1 else [])
 def add(p,status,e,cves,score=None,kind=None,affected=None,fixed=None):
  g=groups(p)
  if not g:return
  row=dict(Product=p,Groups=g,Status=status,Evidence=e,CVE=cves,CVSS=score,ScoreScope=kind,AffectedVersion=affected,FixedVersion=fixed)
  if row not in rows:rows.append(row)
 # Preserve V5 explicit mappings, without promoting them.
 for m in mappings(r):add(m['Product'],'AFFECTED',m['Evidence'],[m['CVE']],m['CVSS'],'product candidate',m['AffectedVersion'],m['FixedVersion'])
 # Attribute/value tables: scores refer to external components, not products.
 scores={}
 for t in r['Tables']:
  if [header(x) for x in t[0]]==['attribute','value']:
   c=ids(' '.join(x[1] for x in t[1:] if len(x)==2 and 'cve' in x[0].lower()))
   for x in t[1:]:
    if len(x)==2 and 'cvss' in x[0].lower():
     m=re.match(r'(\d+(?:\.\d+)?)\b',x[1]);
     if m and 0<=float(m[1])<=10:
      for i in c:scores.setdefault(i,[]); scores[i].append({'CVSS':float(m[1]),'Label':x[0],'Evidence':x[1]})
 for t in r['Tables']:
  h=[header(x) for x in t[0]]
  if len(h)<2 or h[0] not in ('trendai product','trend micro product','product'):continue
  for row in t[1:]:
   if len(row)!=len(h):continue
   p,s=row[:2]
   if h[1].startswith('current status'):
    status='NOT_AFFECTED' if re.match(r'not (impacted|affected|vulnerable)\b',s,re.I) else 'AFFECTED' if re.match(r'(impacted|affected)\b',s,re.I) else 'FIX_REPORTED' if re.match(r'(fixed|addressed|final fix)',s,re.I) else 'UNDER_INVESTIGATION' if re.search(r'investigat',s,re.I) else 'REVIEW_REQUIRED'
    if status=='NOT_AFFECTED' and re.search(r'(?<!not )\bimpacted\b',s,re.I):status='REVIEW_REQUIRED'
    # Multi-CVE status applies to the bulletin scope, not every individual CVE.
    c=scope if len(scope)==1 else []
    add(p,status,s,c,None,None)
   elif h[1].startswith('affected version') and groups(p) and s.lower() not in ('','n/a','none','-'):
    add(p,'AFFECTED',s,[],affected=s)
   elif h[1] in ('updated version','updated versions','fixed version','fixed versions') and groups(p):
    add(p,'FIX_REPORTED',s,scope if len(scope)==1 else [],fixed=s)
 for e in r['V4ImpactEvidence']:
  if e['Product']=='TippingPoint TPS' or e['Product']=='Scan Engines VSAPI / ATSE' or not r['Tables']:
   add(e['Product'],e['Status'],e['Evidence'],e['CVE'])
 # Retain every unresolved advisory in review, including negative classifications.
 candidates=[x for x in rows if x['Status']=='AFFECTED' and x['CVSS'] is not None and x['CVSS']>=7 and x['ScoreScope']=='product candidate']
 watch=[x for x in rows if x['Status'] in ('AFFECTED','FIX_REPORTED','UNDER_INVESTIGATION','REVIEW_REQUIRED')]
 return dict(**r,V6Evidence=rows,V6Candidate=bool(candidates),V6Watch=bool(watch),ComponentScores=scores,ProductionEligibleV6=False)

def main():
 p=argparse.ArgumentParser();p.add_argument('--offline-zip',type=Path);a=p.parse_args()
 if a.offline_zip:
  with zipfile.ZipFile(a.offline_zip) as z:
   assert z.testzip() is None
   names=z.namelist(); read=lambda suffix:z.read(next(n for n in names if n.split('/')[-1]==suffix)); old=json.loads(read('trendmicro_v3_debug.json')); baseline=json.loads(read('trendmicro_v5_debug.json')); pages={r['AdvisoryKey']:read(r['AdvisoryKey']+'.html') for r in old['Advisories']}
 else:
  subprocess.run([sys.executable,'trendmicro_collector_v5.py'],check=True);root=Path('trendmicro_v3_results');old=json.loads((root/'trendmicro_v3_debug.json').read_text());baseline=json.loads(Path('trendmicro_v5_results/trendmicro_v5_debug.json').read_text());pages={r['AdvisoryKey']:(root/(r['AdvisoryKey']+'.html')).read_bytes() for r in old['Advisories']}
 assert len(pages)==len(old['Advisories'])==20
 out=Path('trendmicro_v6_results');out.mkdir(exist_ok=True); results=[analyze(classify(parse(r,pages[r['AdvisoryKey']]))) for r in old['Advisories']]; base={r['AdvisoryKey']:r for r in baseline['Advisories']}
 rss=ET.Element('rss',version='2.0');ch=ET.SubElement(rss,'channel')
 for k,v in [('title','Trend Micro V6 TEST REVIEW ONLY'),('link','https://success.trendmicro.com/'),('description','Review queue, not production alerts')]:ET.SubElement(ch,k).text=v
 for r in results:
  if not (r['V6Watch'] or r['ImpactStatus'] in ('AFFECTED','REVIEW_REQUIRED','UNDER_INVESTIGATION')):continue
  data={k:r.get(k) for k in ('Vendor','AdvisoryKey','Title','URL','OriginalPublishedDate','LastUpdated','CSAFURL')};data.update(CVE=r['CVE'],CVSS=None,Severity='UNKNOWN',AffectedProduct=[],AffectedVersions=[],FixedVersion=[],Summary='TEST REVIEW ONLY; see evidence',ImpactStatus='REVIEW_REQUIRED',ProductionEligible=False,Evidence=r['V6Evidence'],ComponentScores=r['ComponentScores']); item=ET.SubElement(ch,'item')
  for k,v in [('title','[TEST REVIEW] '+r['Title']),('link',r['URL']),('guid',r['URL']),('description',json.dumps(data,ensure_ascii=False))]:ET.SubElement(item,k).text=v
  if r.get('OriginalPublishedDate'):
   dt=datetime.fromisoformat(r['OriginalPublishedDate']);ET.SubElement(item,'pubDate').text=format_datetime(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))
 ET.ElementTree(rss).write(out/'trendmicro_enriched_test.xml',encoding='utf-8',xml_declaration=True)
 report=dict(CollectorVersion='6.0-test',Succeeded=len(results),CandidateCount=sum(r['V6Candidate'] for r in results),ReviewCount=len(ch.findall('item')),ProductionCount=0,Advisories=results)
 (out/'trendmicro_v6_debug.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
 with (out/'trendmicro_v5_v6_comparison.csv').open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.writer(f);w.writerow(['Advisory','V5Candidate','V6Candidate','Watch','EvidenceRows','ComponentScores','Impact']);w.writerows([r['AdvisoryKey'],base[r['AdvisoryKey']]['CandidateEligible'],r['V6Candidate'],r['V6Watch'],len(r['V6Evidence']),json.dumps(r['ComponentScores']),r['ImpactStatus']] for r in results)
 print({k:v for k,v in report.items() if k!='Advisories'})
if __name__=='__main__':main()
