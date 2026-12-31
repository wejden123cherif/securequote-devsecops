"""Explicit read-only lab validation; no credentials or raw findings leave pods.

Uses the existing Grafana sidecar's internal credentials for GET requests only.
Requires operator kubectl exec access, not permissions granted to the exporter.
This validates APIs and data, not browser pixel rendering.
"""
import hashlib
import json
import subprocess
from pathlib import Path
code=r'''
import os,json,requests,datetime
auth=(os.environ['REQ_USERNAME'],os.environ['REQ_PASSWORD'])
base='http://127.0.0.1:3000'
def grafana(path):
 r=requests.get(base+path,auth=auth,timeout=20);r.raise_for_status();return r.json()
dashboard=grafana('/api/dashboards/uid/securequote-security')['dashboard']
datasource=grafana('/api/datasources/uid/prometheus')
existing=grafana('/api/search?type=dash-db')
others=[row['uid'] for row in existing if row.get('uid')!='securequote-security']
existing_ok=all(grafana('/api/dashboards/uid/'+uid).get('dashboard',{}).get('uid')==uid for uid in others)
queries=[]
for panel in dashboard['panels']:
 for target in panel.get('targets',[]):
  expression=target.get('expr','').replace('$scanner','trivy').replace('$severity','.*').replace('$build','.*')
  response=requests.get(datasource['url'].rstrip('/')+'/api/v1/query',params={'query':expression},timeout=30)
  data=response.json()
  queries.append({'panel':panel['title'],'syntax_valid':response.status_code==200 and data.get('status')=='success',
                  'series':len(data.get('data',{}).get('result',[]))})
def query(expression):
 r=requests.get(datasource['url'].rstrip('/')+'/api/v1/query',params={'query':expression},timeout=20);r.raise_for_status();return r.json()['data']['result']
targets=requests.get(datasource['url'].rstrip('/')+'/api/v1/targets',timeout=20).json()['data']['activeTargets']
selected=[{'namespace':t.get('labels',{}).get('namespace'),'health':t['health'],'lastErrorPresent':bool(t.get('lastError'))}
          for t in targets if t.get('labels',{}).get('namespace') in {'falco','securequote-observability'}]
metrics={name:query(expr) for name,expr in {'collection':'securequote_collection_success','gate':'securequote_control_state{control="security-gate"}',
 'trivy':'securequote_vulnerabilities{scanner="trivy"}','ready':'kube_deployment_status_replicas_available{namespace="securequote",deployment="securequote"}',
 'falco_rules':'falcosecurity_falco_rules_matches_total','runtime':'securequote_runtime_control_state'}.items()}
print(json.dumps({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'title':dashboard['title'],'uid':dashboard['uid'],
 'datasource':{'uid':datasource['uid'],'type':datasource['type']},'panels':len(dashboard['panels']),
 'existing_dashboards_checked':len(others),'existing_dashboards_load':existing_ok,'queries':queries,'targets':selected,'metrics':metrics},ensure_ascii=False))
'''
result=subprocess.run(['kubectl','-n','monitoring','exec','-i','deployment/monitoring-grafana','-c','grafana-sc-dashboard','--','python','-'],
 input=code,text=True,encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=180)
if result.returncode: raise SystemExit('Live monitoring API validation failed; inspect privately')
report=json.loads(result.stdout)
report['status'] = 'PASS' if (report['existing_dashboards_load']
    and all(row['syntax_valid'] for row in report['queries'])
    and {row['namespace'] for row in report['targets'] if row['health'] == 'up' and not row['lastErrorPresent']}
        == {'falco', 'securequote-observability'}
    and all(report['metrics'][name] for name in ('collection','gate','trivy','ready','falco_rules','runtime'))
    and report['metrics']['collection'][0]['value'][1] == '1') else 'FAIL'
source_code=r'''
import collector as c
from pathlib import Path
import collections,json
api=c.GitHub('/credential/token')
snapshot=c.loads(Path('/state/history.json').read_bytes())
rows=snapshot['runs']
compared=[]
for row in [rows[0],rows[-1]] if rows else []:
 artifacts=api.get('/actions/runs/'+row['run_id']+'/artifacts?per_page=100')['artifacts']
 artifact=next(a for a in artifacts if a['name']=='evidence-container-'+row['attempt'])
 files=api.archive(artifact)
 counts=collections.Counter(v['Severity'] for result in c.json_file(files,'trivy.json')['Results']
                            for v in result.get('Vulnerabilities') or [])
 actual={'trivy':{severity:counts[severity] for severity in c.SEVERITIES}}
 counts=collections.Counter(v['vulnerability']['severity'].upper() for v in c.json_file(files,'grype.json')['matches'])
 actual['grype']={severity:counts[severity] for severity in c.SEVERITIES}
 compared.append({'run_id':row['run_id'],'build':row['number'],'attempt':row['attempt'],
  'archive_digest':artifact['digest'],'source_counts':actual,'exporter_counts':row['vulnerabilities'],
  'counts_match':actual==row['vulnerabilities']})
print(json.dumps({'retained_builds':len(rows),'failed_builds':[r['number'] for r in rows if r['conclusion']=='failure'],
 'latest_controls':rows[0]['controls'] if rows else {}, 'latest_compliance_records':len(rows[0]['compliance']) if rows else 0,
 'comparisons':compared}))
'''
result=subprocess.run(['kubectl','-n','securequote-observability','exec','-i','deployment/security-exporter',
    '--','python','-B','-'],input=source_code,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=300)
if result.returncode:
    report['status']='FAIL'
    report['source_audit']={'status':'ERROR','code':'SOURCE_AUDIT_UNAVAILABLE'}
else:
    report['source_audit']=json.loads(result.stdout)
    if not (report['source_audit']['comparisons'] and report['source_audit']['latest_compliance_records']
            and all(row['counts_match'] for row in report['source_audit']['comparisons'])):
        report['status']='FAIL'
folder=Path('reports/monitoring-live');folder.mkdir(parents=True,exist_ok=True)
(folder/'validation.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
(folder/'checksums.json').write_text(json.dumps({'validation.json':hashlib.sha256((folder/'validation.json').read_bytes()).hexdigest()},indent=2)+'\n')
print(json.dumps({key:report[key] for key in ('status','title','uid','panels','existing_dashboards_checked','existing_dashboards_load','targets','source_audit')}))
print('Valid PromQL:',sum(r['syntax_valid'] for r in report['queries']),'/',len(report['queries']))
print('Missing data panels:',[r['panel'] for r in report['queries'] if not r['series']])
raise SystemExit(0 if report['status']=='PASS' else 1)
