"""Import explicit router/DHCP event evidence without fabricating a network join time."""
import csv
from datetime import datetime,timezone
from io import StringIO
from .discovery import normalize_mac
from .security import target_in_scope

MAX_ROUTER_CSV=2*1024*1024


def parse_router_csv(raw,scope):
    if isinstance(raw,str):raw=raw.encode('utf-8')
    if len(raw)>MAX_ROUTER_CSV:raise ValueError('Router event imports are limited to 2 MiB.')
    text=raw.decode('utf-8-sig');reader=csv.DictReader(StringIO(text))
    if not {'ip','mac','event','time','source'}.issubset(reader.fieldnames or []):raise ValueError('Required CSV columns: ip,mac,event,time,source. Optional: hostname.')
    result=[]
    for line in reader:
        if len(result)>=10000:raise ValueError('Import at most 10,000 router events.')
        ip=target_in_scope(line['ip'].strip(),scope);mac=normalize_mac(line['mac'])
        if not mac:raise ValueError('Each router event needs a valid unicast MAC address.')
        event=line['event'].strip()
        if event not in ('router_connected','router_disconnected','dhcp_lease'):raise ValueError('Event must be router_connected, router_disconnected or dhcp_lease.')
        try:when=datetime.fromisoformat(line['time'].strip().replace('Z','+00:00'))
        except ValueError as exc:raise ValueError('Use an ISO 8601 time with a timezone.') from exc
        if when.tzinfo is None:raise ValueError('Router timestamps need an explicit timezone, such as +00:00 or +05:00.')
        source=line['source'].strip()[:200]
        if not source:raise ValueError('Record the router/log source for each event.')
        result.append({'ip':ip,'mac':mac,'event':event,'time':when.astimezone(timezone.utc).isoformat(),
                       'source':source,'hostname':line.get('hostname','')[:255]})
    if not result:raise ValueError('No router events found.')
    return result
