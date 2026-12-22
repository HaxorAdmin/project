"""Bounded offline NVD 2.0 catalog import and conservative application-CPE matching."""
import json
import re
from urllib.parse import unquote, urlsplit

MAX_CATALOG=10*1024*1024


def cpe_parts(value):
    value=unquote(str(value))
    if '\\' in value:return None
    if value.startswith('cpe:2.3:'):
        parts=value.split(':')[2:]
    elif value.startswith('cpe:/'):
        parts=value[5:].split(':')
    else:return None
    if len(parts)<4 or parts[0]!='a' or any(x in ('','*','-') for x in parts[1:3]):return None
    return tuple(x.casefold() for x in parts[:4])


def numeric_version(value):
    match=re.fullmatch(r'(\d+(?:\.\d+){0,5})(?:p(\d+))?',str(value),re.I)
    if not match:return None
    numbers=tuple(int(x) for x in match[1].split('.'))
    return numbers+(0,)*(6-len(numbers))+(int(match[2] or 0),)


def matches_rule(observed,rule):
    actual=cpe_parts(observed);expected=cpe_parts(rule.get('criteria',''))
    if not actual or not expected or actual[:3]!=expected[:3] or actual[3] in ('','*','-'):return False
    if expected[3] not in ('*',actual[3]):return False
    bounds=[(key,rule[key]) for key in ('versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding') if rule.get(key)]
    if expected[3]=='*' and not bounds:return False
    for key,bound in bounds:
        a,b=numeric_version(actual[3]),numeric_version(bound)
        if a is None or b is None:return False
        if key=='versionStartIncluding' and a<b:return False
        if key=='versionStartExcluding' and a<=b:return False
        if key=='versionEndIncluding' and a>b:return False
        if key=='versionEndExcluding' and a>=b:return False
    return True


def parse_nvd_catalog(raw):
    if isinstance(raw,str):raw=raw.encode('utf-8')
    if len(raw)>MAX_CATALOG:raise ValueError('Import an NVD JSON subset no larger than 10 MiB.')
    try:data=json.loads(raw)
    except ValueError as exc:raise ValueError('Invalid NVD JSON.') from exc
    items=data.get('vulnerabilities') if isinstance(data,dict) else None
    if not isinstance(items,list) or len(items)>2000:raise ValueError('Use NVD 2.0 JSON with at most 2,000 vulnerabilities per import.')
    result=[]
    for item in items:
        cve=item.get('cve',{});identity=cve.get('id','')
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}',identity) or cve.get('vulnStatus')=='Rejected':continue
        rules=[]
        def walk(node,depth=0):
            if depth>8:raise ValueError('CVE configuration nesting is too deep.')
            if node.get('negate'):return
            for rule in node.get('cpeMatch',[]):
                if rule.get('vulnerable') is True and cpe_parts(rule.get('criteria','')):
                    rules.append({k:str(rule[k])[:512] for k in ('criteria','versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding') if k in rule})
                    if len(rules)>500:raise ValueError('Too many CPE criteria in one CVE.')
            for child in node.get('nodes',[])+node.get('children',[]):walk(child,depth+1)
        for configuration in cve.get('configurations',[]):walk(configuration)
        if not rules:continue
        description=next((d.get('value','') for d in cve.get('descriptions',[]) if d.get('lang')=='en'),'Imported CVE record')[:2000]
        references=[]
        for ref in cve.get('references',[]):
            url=ref.get('url','');parts=urlsplit(url)
            if parts.scheme=='https' and parts.hostname and not parts.username and not parts.password:references.append(url[:2000])
        severity='Unknown'
        for key in ('cvssMetricV31','cvssMetricV30','cvssMetricV2'):
            metric=cve.get('metrics',{}).get(key,[])
            if metric:
                severity=str(metric[0].get('cvssData',{}).get('baseSeverity',metric[0].get('baseSeverity','Unknown'))).title();break
        result.append({'id':identity,'description':description,'rules':rules,'references':references[:10],
                       'severity':severity,'source':'Imported NVD 2.0 JSON',
                       'modified':str(cve.get('lastModified',''))[:100]})
    if not result:raise ValueError('No supported application-CPE criteria found. OS-only, hardware-only and unsupported CPE forms are not matched.')
    return result


def index_catalog(catalog):
    index={}
    for advisory in catalog:
        for rule in advisory['rules']:
            part=cpe_parts(rule.get('criteria',''))
            if part:index.setdefault(part[:3],{})[advisory['id']]=advisory
    return index


def catalog_findings(services,catalog):
    result=[];seen=set()
    index=catalog if isinstance(catalog,dict) else index_catalog(catalog)
    for service in services:
        if service.get('state','').lower()!='open':continue
        candidates={}
        for cpe in service.get('cpe',[]):
            part=cpe_parts(cpe)
            if part:candidates.update(index.get(part[:3],{}))
        for advisory in candidates.values():
            key=(advisory['id'],service['port'])
            if key in seen:continue
            if not any(matches_rule(cpe,rule) for cpe in service.get('cpe',[]) for rule in advisory['rules']):continue
            seen.add(key)
            result.append({'id':advisory['id'],'port':service['port'],'title':advisory['description'][:140],
                'severity':advisory['severity'],'status':'Candidate — needs verification','confidence':'CPE/version evidence only',
                'evidence':f"Reported application CPE matched imported NVD criteria on TCP {service['port']}; {service.get('product','')} {service.get('version','')}",
                'explanation':advisory['description']+' Platform/configuration combinations, patch backports and authenticity of reported versions are not verified. Full NVD applicability logic is not evaluated.',
                'remediation':'Review the vendor advisory and installed package/firmware status. Apply the vendor security update and rescan. A version match does not prove exploitable behavior.',
                'references':advisory['references'] or ['https://nvd.nist.gov/vuln/detail/'+advisory['id']],
                'confirmed_exploitable':False,'catalog_modified':advisory['modified']})
    return result
