import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import asyncio
from dataclasses import asdict
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from app.security import (target_in_scope,nmap_command,parse_nmap_xml,security_findings,services_from_web,ServiceWorker,MAX_XML)
from app.discovery import ScanOptions
from app.inventory import InventoryStore,export_data,network_report
from app.nearby import wifi_windows,wifi_linux,ble_observations
from app.network_window import NetworkWindow,DeviceDialog

APP=QApplication.instance() or QApplication([])
SCOPE='192.168.50.0/24'
def xml(ip='192.168.50.5',version='2.4.49'):
 return f'''<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun start="1700000000"><host><status state="up"/>
 <address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/>
 <service name="http" product="Apache httpd" version="{version}" method="probed" conf="10"><cpe>cpe:/a:apache:http_server:{version}</cpe></service>
 </port></ports></host></nmaprun>'''
def observation(time,presence='Responding',mac='00:11:22:33:44:55'):
 return {'ip':'192.168.50.5','time':time.isoformat(),'presence':presence,'mac':mac,'ports':{'80':{'state':'Open'}},'web':[],'evidence':[]}

class ServiceEvidenceTests(unittest.TestCase):
 def test_private_target(self):self.assertEqual(target_in_scope('192.168.50.5',SCOPE),'192.168.50.5')
 def test_scope_boundaries(self):
  for ip in ['8.8.8.8','127.0.0.1','192.168.51.5','192.168.50.0','192.168.50.255','-sC','host.local']:
   with self.subTest(ip=ip),self.assertRaises(ValueError):target_in_scope(ip,SCOPE)
 def test_fixed_command(self):
  command=nmap_command('192.168.50.5',SCOPE,[443,80],'/usr/bin/nmap');self.assertEqual(command[-1],'192.168.50.5');self.assertIn('80,443',command)
  for flag in ['--script','-A','-O','--osscan-guess']:self.assertNotIn(flag,command)
 def test_port_limit(self):
  with self.assertRaises(ValueError):nmap_command('192.168.50.5',SCOPE,list(range(1,66)),'nmap')
 def test_missing_nmap(self):
  with patch('app.security.shutil.which',return_value=None),self.assertRaisesRegex(ValueError,'not installed'):nmap_command('192.168.50.5',SCOPE,[80])
 def test_xml_fact_and_cpe(self):
  data=parse_nmap_xml(xml(),SCOPE)[0];f=data['services'][0];self.assertEqual(f['product'],'Apache httpd');self.assertEqual(f['version'],'2.4.49');self.assertEqual(f['confidence'],10);self.assertTrue(f['cpe']);self.assertEqual(data['reported_scan_started'],'1700000000')
 def test_xml_out_of_scope_atomic(self):
  raw=xml().replace('</nmaprun>','<host><address addr="8.8.8.8" addrtype="ipv4"/></host></nmaprun>')
  with self.assertRaises(ValueError):parse_nmap_xml(raw,SCOPE)
 def test_xml_wrong_host(self):
  with self.assertRaises(ValueError):parse_nmap_xml(xml(),SCOPE,'192.168.50.6')
 def test_entities_rejected(self):
  for raw in ['<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd"><nmaprun/>','<!DOCTYPE nmaprun [<!ENTITY x "abc">]><nmaprun>&x;</nmaprun>']:
   with self.assertRaises(ValueError):parse_nmap_xml(raw,SCOPE)
 def test_utf16_declarations_rejected(self):
  with self.assertRaises(ValueError):parse_nmap_xml(xml().encode('utf-16'),SCOPE)
 def test_xml_size_limit(self):
  with self.assertRaises(ValueError):parse_nmap_xml(b' '*(MAX_XML+1),SCOPE)
 def test_invalid_xml(self):
  for raw in ['<root/>','<nmaprun><host>','<nmaprun/>']:
   with self.assertRaises(ValueError):parse_nmap_xml(raw,SCOPE)
 def test_apache_candidates_not_confirmed(self):
  f=security_findings(parse_nmap_xml(xml(),SCOPE)[0]['services']);self.assertEqual({x['id'] for x in f},{'CVE-2021-41773','CVE-2021-42013'});self.assertTrue(all(not x['confirmed_exploitable'] and 'Candidate' in x['status'] for x in f))
 def test_unaffected_version(self):self.assertFalse(security_findings(parse_nmap_xml(xml(version='2.4.51'),SCOPE)[0]['services']))
 def test_apache_50(self):self.assertEqual([f['id'] for f in security_findings(parse_nmap_xml(xml(version='2.4.50'),SCOPE)[0]['services'])],['CVE-2021-42013'])
 def test_table_hint_no_cve(self):self.assertTrue(all(f['id'].startswith('REVIEW-') for f in security_findings([],{'23':{'state':'Open'},'445':{'state':'Open'}})))
 def test_openssh_server_range_and_backports(self):
  def findings(v):return security_findings([{'product':'OpenSSH','version':v,'port':22,'state':'open'}])
  for v in ['8.5p1','9.7p1 Ubuntu-1']:self.assertTrue(findings(v))
  for v in ['8.4p1','9.8p1','9.7p2','unknown']:self.assertFalse(findings(v))
  self.assertIn('backports',findings('9.7p1')[0]['explanation'])
 def test_closed_service_no_candidate(self):
  facts=parse_nmap_xml(xml(),SCOPE)[0]['services'];facts[0]['state']='closed';self.assertEqual(security_findings(facts),[])
 def test_http_header_evidence(self):
  facts=services_from_web({'web':[{'port':80,'server':'Apache/2.4.49 (Unix)'}]});self.assertEqual(facts[0]['version'],'2.4.49');self.assertEqual(facts[0]['method'],'banner')
 def test_duplicate_advisory_collapsed(self):
  facts=parse_nmap_xml(xml(),SCOPE)[0]['services'];self.assertEqual(len(security_findings(facts+facts)),2)
 def test_cancelled_worker_no_process(self):
  worker=ServiceWorker('192.168.50.5',SCOPE,[80]);worker.stop()
  with patch('app.security.nmap_command',return_value=['nmap']),patch('app.security.subprocess.Popen') as process:worker.run();process.assert_not_called()

class StoreTimingTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.store=InventoryStore(self.temp.name);self.addCleanup(self.temp.cleanup);self.addCleanup(self.store.close)
  self.options=asdict(ScanOptions(SCOPE,ports=[80]));self.base=datetime(2026,12,22,12,tzinfo=timezone.utc)
 def record(self,at,presence='Responding',mac='00:11:22:33:44:55',sid=None):
  sid=sid or self.store.begin(self.options,254);self.store.record(sid,[observation(at,presence,mac)]);return sid
 def test_response_span_is_sampled(self):
  self.record(self.base);self.record(self.base+timedelta(seconds=90));detail=self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=100));self.assertEqual(detail['sampled_span_seconds'],90);self.assertEqual(detail['samples'],2);self.assertIn('Unavailable',detail['connection_time'])
 def test_duplicate_record_does_not_add_sample(self):
  sid=self.record(self.base);self.record(self.base,sid=sid);self.assertEqual(self.store.presence_detail(SCOPE,'192.168.50.5',self.base)['samples'],1)
 def test_response_gap_reset(self):
  self.record(self.base);self.record(self.base+timedelta(seconds=400));self.assertEqual(self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=400))['sampled_span_seconds'],0)
 def test_no_response_breaks_window(self):
  self.record(self.base);self.record(self.base+timedelta(seconds=30),'No response');self.assertFalse(self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=40))['recent'])
 def test_cached_neighbor_breaks_window(self):
  self.record(self.base);self.record(self.base+timedelta(seconds=30),'Neighbor observed');self.assertFalse(self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=40))['recent'])
 def test_identity_change_resets_window(self):
  self.record(self.base);self.record(self.base+timedelta(seconds=30),mac='00:22:33:44:55:66');self.assertEqual(self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=40))['sampled_span_seconds'],0)
 def test_stale_not_current_connection(self):
  self.record(self.base);self.assertFalse(self.store.presence_detail(SCOPE,'192.168.50.5',self.base+timedelta(seconds=301))['recent'])
 def test_assessment_and_review_persist(self):
  self.store.save_assessments(SCOPE,parse_nmap_xml(xml(),SCOPE));f=self.store.security_rows(SCOPE)[0];self.store.review_finding(f,'Investigating','Check vendor package');self.assertEqual(self.store.security_rows(SCOPE)[0]['review']['status'],'Investigating');self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM finding_review_journal').fetchone()[0],1)
 def test_advisories_in_report_and_json(self):
  sid=self.record(self.base);self.store.save_assessments(SCOPE,parse_nmap_xml(xml(),SCOPE));data=export_data(self.store,sid);self.assertTrue(data['security_findings']);report=network_report(data);self.assertIn('CVE-2021-41773',report);self.assertIn('Candidates are not confirmed',report)
 def test_import_scope_validation_before_write(self):
  data=parse_nmap_xml(xml(),SCOPE);data.append({**data[0],'ip':'8.8.8.8'})
  with self.assertRaises(ValueError):self.store.save_assessments(SCOPE,data)
  self.assertEqual(self.store.assessments(),[])
 def test_radio_batches_persist(self):
  self.store.save_nearby('wifi',{'records':[{'address':'00:11:22:33:44:55'}],'note':'Cached AP'});self.assertEqual(self.store.nearby_history()[0]['records'][0]['address'],'00:11:22:33:44:55')

class NearbyTests(unittest.TestCase):
 def test_windows_not_client_inventory(self):
  raw='SSID 1 : Lab WiFi\n Authentication : WPA2-Personal\n BSSID 1 : 00:11:22:33:44:55\n Signal : 80%\n Channel : 6\n';r=wifi_windows(raw);self.assertEqual(len(r),1);self.assertEqual(r[0]['kind'],'Wi-Fi access point');self.assertEqual(r[0]['channel'],'6')
 def test_linux_escaped_identifiers(self):
  raw=r'Lab\:WiFi:00\:11\:22\:33\:44\:55:6:75:WPA2';r=wifi_linux(raw);self.assertEqual(r[0]['name'],'Lab:WiFi');self.assertEqual(r[0]['address'],'00:11:22:33:44:55')
 def test_malformed_radio_rows(self):self.assertEqual(wifi_linux('bad:data'),[]);self.assertEqual(wifi_windows('No wireless interface'),[])
 def test_ble_advertisements_without_connection(self):
  class Scanner:
   def __init__(self,detection_callback):self.callback=detection_callback
   async def __aenter__(self):
    self.callback(SimpleNamespace(address='AA:BB:CC:DD:EE:FF',name='Advertiser'),SimpleNamespace(local_name='Test sensor',rssi=-60,service_uuids=['1234'],manufacturer_data={123:b'fixture'}));return self
   async def __aexit__(self,*_):pass
  import threading
  with patch('bleak.BleakScanner',Scanner):result=asyncio.run(ble_observations(threading.Event(),timeout=.1))
  self.assertEqual(result['records'][0]['name'],'Test sensor');self.assertNotIn('manufacturer_data',result['records'][0]);self.assertIn('does not establish distance',result['note'])

class AdvancedGuiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.window=NetworkWindow(self.temp.name,auto_detect=False);self.window.motion=False;self.errors=[];self.window.error=self.errors.append
 def tearDown(self):self.window.close();APP.processEvents();self.temp.cleanup()
 def test_new_pages(self):
  self.assertEqual(self.window.stack.count(),7)
  for page in [5,6]:self.window.navigate(page);self.assertEqual(self.window.stack.currentIndex(),page)
 def test_opt_in_blocks_service_launch(self):
  with patch('app.advanced_workspace.ServiceWorker') as worker:self.window.advanced.identify();worker.assert_not_called()
  self.assertTrue(self.errors)
 def test_opt_in_blocks_radio_launch(self):
  with patch('app.advanced_workspace.NearbyWorker') as worker:self.window.advanced.observe('ble');worker.assert_not_called()
  self.assertTrue(self.errors)
 def test_findings_search_and_details(self):
  self.window.active_scope=SCOPE;self.window.store.save_assessments(SCOPE,parse_nmap_xml(xml(),SCOPE));self.window.advanced.refresh();self.assertEqual(self.window.advanced.findings.proxy.rowCount(),2)
  self.window.advanced.search.setText('41773');self.assertEqual(self.window.advanced.findings.proxy.rowCount(),1);self.window.advanced.findings.selectRow(0);self.window.advanced.show_finding();self.assertIn('Recommended action',self.window.advanced.detail.toPlainText())
 def test_findings_follow_selected_scope(self):
  self.window.active_scope='192.168.60.0/24';self.window.scope_edit.setText(SCOPE);self.window.store.save_assessments(SCOPE,parse_nmap_xml(xml(),SCOPE));self.window.advanced.refresh();self.assertEqual(self.window.advanced.findings.proxy.rowCount(),2)
 def test_radio_failure_has_honest_status(self):
  from app.nearby import NearbyWorker
  from PySide6.QtTest import QTest
  import time
  class FailingRadio(NearbyWorker):
   def run(self):self.failed.emit('Nearby observation unavailable: adapter disabled')
  advanced=self.window.advanced;advanced.radio_authorized.setChecked(True)
  with patch('app.advanced_workspace.NearbyWorker',FailingRadio):advanced.observe('ble')
  deadline=time.monotonic()+3
  while advanced.workers and time.monotonic()<deadline:APP.processEvents();QTest.qWait(10)
  self.assertFalse(advanced.workers);self.assertIn('unavailable',advanced.radio_status.text());self.assertFalse(advanced.radio_activity.isVisible())
 def test_radio_snapshot_display(self):
  result={'records':[{'kind':'Wi-Fi access point','name':'Lab','address':'00:11:22:33:44:55','signal':'70%','channel':'6','source':'fixture'}],'note':'Fixture only'}
  self.window.advanced.record_radio('wifi',result);self.assertEqual(self.window.advanced.radio_table.proxy.rowCount(),1);self.assertTrue(self.window.store.nearby_history())


class CatalogAndRouterTests(unittest.TestCase):
 def catalog(self):
  return {'vulnerabilities':[{'cve':{'id':'CVE-2099-12345','vulnStatus':'Analyzed','descriptions':[{'lang':'en','value':'Controlled parser fixture; not a real advisory.'}],
   'configurations':[{'nodes':[{'operator':'OR','cpeMatch':[{'vulnerable':True,'criteria':'cpe:2.3:a:testvendor:testservice:*:*:*:*:*:*:*:*','versionStartIncluding':'2.0','versionEndExcluding':'2.5'}]}]}],
   'references':[{'url':'https://example.com/advisory'}],'metrics':{'cvssMetricV31':[{'cvssData':{'baseSeverity':'HIGH'}}]}}}]}
 def test_nvd_supported_range(self):
  from app.advisories import parse_nvd_catalog,catalog_findings
  catalog=parse_nvd_catalog(json.dumps(self.catalog()));fact={'port':1234,'state':'open','cpe':['cpe:/a:testvendor:testservice:2.4'],'product':'testservice','version':'2.4'}
  self.assertEqual(catalog_findings([fact],catalog)[0]['id'],'CVE-2099-12345');fact['cpe']=['cpe:/a:testvendor:testservice:2.5'];self.assertEqual(catalog_findings([fact],catalog),[])
 def test_wrong_product_no_match(self):
  from app.advisories import parse_nvd_catalog,catalog_findings
  self.assertFalse(catalog_findings([{'port':80,'state':'open','cpe':['cpe:/a:other:testservice:2.4']}],parse_nvd_catalog(json.dumps(self.catalog()))))
 def test_no_version_no_cve(self):
  from app.advisories import parse_nvd_catalog,catalog_findings
  self.assertFalse(catalog_findings([{'port':80,'state':'open','cpe':['cpe:/a:testvendor:testservice:*']}],parse_nvd_catalog(json.dumps(self.catalog()))))
 def test_rejected_nvd_record(self):
  from app.advisories import parse_nvd_catalog
  data=self.catalog();data['vulnerabilities'][0]['cve']['vulnStatus']='Rejected'
  with self.assertRaises(ValueError):parse_nvd_catalog(json.dumps(data))
 def test_unsupported_hardware_cpe(self):
  from app.advisories import cpe_parts
  self.assertIsNone(cpe_parts('cpe:/h:vendor:camera:1.0'))
 def test_version_comparison_is_conservative(self):
  from app.advisories import matches_rule
  rule={'criteria':'cpe:/a:vendor:app:*','versionEndExcluding':'2.0'}
  self.assertFalse(matches_rule('cpe:/a:vendor:app:1.2-ubuntu1',rule))
 def test_store_catalog_cache_refresh(self):
  from app.advisories import parse_nvd_catalog
  with tempfile.TemporaryDirectory() as d:
   store=InventoryStore(d);self.assertEqual(store.catalog(),[]);store.save_catalog(parse_nvd_catalog(json.dumps(self.catalog())));self.assertEqual(len(store.catalog()),1);self.assertTrue(store.catalog_index());store.close()
 def test_router_csv_timezone_and_kind(self):
  from app.router_evidence import parse_router_csv
  raw='ip,mac,event,time,source,hostname\n192.168.50.5,00:11:22:33:44:55,dhcp_lease,2026-12-22T17:00:00+05:00,router-export,lab\n'
  events=parse_router_csv(raw,SCOPE);self.assertEqual(events[0]['time'],'2026-12-22T12:00:00+00:00');self.assertEqual(events[0]['event'],'dhcp_lease')
 def test_router_csv_missing_timezone(self):
  from app.router_evidence import parse_router_csv
  raw='ip,mac,event,time,source\n192.168.50.5,00:11:22:33:44:55,router_connected,2026-12-22T12:00:00,router-export\n'
  with self.assertRaises(ValueError):parse_router_csv(raw,SCOPE)
 def test_router_csv_scope_rejected(self):
  from app.router_evidence import parse_router_csv
  raw='ip,mac,event,time,source\n8.8.8.8,00:11:22:33:44:55,router_connected,2026-12-22T12:00:00Z,router-export\n'
  with self.assertRaises(ValueError):parse_router_csv(raw,SCOPE)
 def test_router_event_deduplication(self):
  from app.router_evidence import parse_router_csv
  raw='ip,mac,event,time,source\n192.168.50.5,00:11:22:33:44:55,router_connected,2026-12-22T12:00:00Z,router-export\n'
  events=parse_router_csv(raw,SCOPE)
  with tempfile.TemporaryDirectory() as d:
   store=InventoryStore(d);store.save_router_events(SCOPE,events);store.save_router_events(SCOPE,events);self.assertEqual(len(store.router_events(SCOPE)),1);store.close()

if __name__=='__main__':unittest.main()
