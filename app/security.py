"""Service evidence and non-exploitative security review for authorized private scopes."""
from __future__ import annotations
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from PySide6.QtCore import QThread, Signal
from .discovery import validate_scope, parse_ports, hidden_options, utc

MAX_XML = 8 * 1024 * 1024
APACHE_SOURCE = 'https://httpd.apache.org/security/vulnerabilities_24.html'
OPENSSH_SOURCE = 'https://www.openssh.org/releasenotes.html'


def target_in_scope(address, scope):
    network = validate_scope(scope)
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError('Choose a single private IPv4 device address.') from exc
    if ip.version != 4 or ip not in network:
        raise ValueError('Device address must be inside the selected private subnet.')
    if network.prefixlen < 31 and ip in (network.network_address, network.broadcast_address):
        raise ValueError('Choose a host address, not the subnet or broadcast address.')
    return str(ip)


def nmap_command(address, scope, ports, executable=None):
    address = target_in_scope(address, scope)
    selected = parse_ports(','.join(map(str, ports)))
    executable = executable or shutil.which('nmap')
    if not executable:
        raise ValueError('Nmap is not installed or is not on PATH. Install it from nmap.org, or import an authorized Nmap XML file.')
    # Fixed arguments: no shell, user-supplied flags, NSE scripts, logins or OS probes.
    return [executable, '-sT', '-sV', '--version-light', '-Pn', '-n',
            '--max-retries', '1', '--host-timeout', '90s', '--max-rate', '20',
            '-p', ','.join(map(str, selected)), '-oX', '-', address]


def parse_nmap_xml(raw, scope, expected_ip=None):
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if b'\x00' in raw:
        raise ValueError('Use UTF-8 Nmap XML; UTF-16 and null bytes are not supported.')
    if len(raw) > MAX_XML:
        raise ValueError('XML evidence is limited to 8 MiB.')
    # Nmap's ordinary bare doctype is allowed; entities/external DTDs are not.
    raw = re.sub(br'<!DOCTYPE\s+nmaprun\s*>', b'', raw, flags=re.I)
    if re.search(br'<!DOCTYPE|<!ENTITY', raw, re.I):
        raise ValueError('External or custom XML declarations are not supported.')
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError('The file is not valid Nmap XML.') from exc
    if root.tag != 'nmaprun':
        raise ValueError('Choose Nmap XML with an nmaprun root.')
    validate_scope(scope)
    result = []
    hosts = root.findall('host')
    if len(hosts) > 4094:
        raise ValueError('Too many hosts in this XML file.')
    for host in hosts:
        addr = next((a.get('addr', '') for a in host.findall('address') if a.get('addrtype') == 'ipv4'), '')
        ip = target_in_scope(addr, scope)
        if expected_ip and ip != expected_ip:
            raise ValueError('Service output contains an unexpected device address.')
        ports = host.findall('./ports/port')
        if len(ports) > 512:
            raise ValueError('Import at most 512 port observations per host.')
        status = host.find('status')
        facts = []
        for port in ports:
            if port.get('protocol') != 'tcp':
                continue
            number = int(port.get('portid', '0'))
            if not 1 <= number <= 65535:
                raise ValueError('Invalid TCP port in XML.')
            state = port.find('state')
            service = port.find('service')
            state_name = state.get('state', 'unknown') if state is not None else 'unknown'
            fact = {'port': number, 'protocol': 'tcp', 'state': state_name,
                    'name': '', 'product': '', 'version': '', 'extra': '', 'os_hint': '',
                    'method': 'unknown', 'confidence': 0, 'cpe': []}
            if service is not None:
                for xml_key, key in [('name', 'name'), ('product', 'product'), ('version', 'version'),
                                     ('extrainfo', 'extra'), ('ostype', 'os_hint'), ('method', 'method')]:
                    fact[key] = service.get(xml_key, '')[:512]
                try:
                    fact['confidence'] = max(0, min(10, int(service.get('conf', '0'))))
                except ValueError:
                    pass
                fact['cpe'] = [c.text[:512] for c in service.findall('cpe') if c.text][:16]
            facts.append(fact)
        names = [n.get('name', '')[:255] for n in host.findall('./hostnames/hostname')]
        result.append({'ip': ip, 'hostnames': names[:16], 'host_status': status.get('state', 'unknown') if status is not None else 'unknown',
                       'services': facts, 'source': 'Nmap XML', 'observed_at': utc(),
                       'reported_scan_started': root.get('startstr', root.get('start', ''))[:100],
                       'reported_scan_ended': host.get('endtime', '')[:30]})
    if not result:
        raise ValueError('No IPv4 host evidence was found in this XML file.')
    return result


def services_from_web(device):
    result = []
    for observation in device.get('web', []):
        banner = observation.get('server', '')
        match = re.search(r'\b(Apache|nginx)[/ ](\d+(?:\.\d+){1,3})(?:\b|$)', banner, re.I)
        if match:
            result.append({'port': observation['port'], 'protocol': 'tcp', 'state': 'open',
                           'name': 'http', 'product': 'Apache httpd' if match[1].lower() == 'apache' else 'nginx',
                           'version': match[2], 'extra': banner[:512], 'source': 'Advertised HTTP Server header',
                           'method': 'banner', 'confidence': 3, 'cpe': [('cpe:/a:apache:http_server:' if match[1].lower()=='apache' else 'cpe:/a:nginx:nginx:')+match[2]]})
    return result


def security_findings(services, ports=None):
    """Candidate advisories are deliberately not vulnerability confirmations."""
    findings = []
    seen = set()
    for fact in services:
        if fact.get('state', '').lower() != 'open':
            continue
        product, version = fact.get('product', '').casefold(), fact.get('version', '')
        numeric = re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?(?:p(\d+))?(?:\b|$)', version)
        if not numeric:
            continue
        detected = '.'.join(numeric.groups()[:3]) if numeric[3] else f'{numeric[1]}.{numeric[2]}'
        advisories = []
        if product in ('apache httpd', 'apache http server', 'apache'):
            if detected == '2.4.49':
                advisories.append(('CVE-2021-41773', 'Apache HTTP Server path traversal', APACHE_SOURCE,
                                   'Affected upstream version reported. Alias/path access rules and CGI configuration affect impact.',
                                   'Upgrade to a currently supported vendor-patched Apache package. Review Alias access restrictions and disable unnecessary CGI.'))
            if detected in ('2.4.49', '2.4.50'):
                advisories.append(('CVE-2021-42013', 'Apache HTTP Server incomplete traversal fix', APACHE_SOURCE,
                                   'Upstream 2.4.49/2.4.50 version reported; configuration and vendor patches require verification.',
                                   'Apply the vendor security update, then confirm the installed package and review access rules.'))
        if product == 'openssh' and numeric[4] is not None and (8, 5, 1) <= (int(numeric[1]), int(numeric[2]), int(numeric[4])) <= (9, 7, 1):
            advisories.append(('CVE-2024-6387', 'OpenSSH server signal-handler race', OPENSSH_SOURCE,
                               'Version is in the portable upstream 8.5p1–9.7p1 range. Platform, libc, server configuration and distribution backports are not verified.',
                               'Install the vendor-patched OpenSSH server package. Verify package security status locally; do not rely on a banner alone.'))
        for cve, title, reference, conditions, remediation in advisories:
            key = (cve, fact['port'])
            if key in seen:
                continue
            seen.add(key)
            findings.append({'id': cve, 'port': fact['port'], 'title': title, 'severity': 'Critical',
                             'status': 'Candidate — needs verification', 'confidence': 'Version evidence only',
                             'evidence': f"{fact.get('product')} {version}; TCP {fact['port']}; {fact.get('source', 'Nmap service identification')}",
                             'explanation': conditions + ' A banner may be inaccurate or patched without a version change.',
                             'remediation': remediation, 'references': [reference], 'confirmed_exploitable': False})
    open_ports = {int(p) for p, v in (ports or {}).items() if v.get('state', '').lower() == 'open'}
    open_ports.update(f['port'] for f in services if f.get('state', '').lower() == 'open')
    reviews = {21: ('FTP exposure', 'Use an encrypted file-transfer service where possible. Restrict access to trusted administration networks.'),
               23: ('Telnet exposure', 'Disable Telnet and use a supported secure administration protocol.'),
               445: ('File-sharing exposure', 'Confirm file sharing is required; restrict it to trusted devices and apply vendor updates.'),
               3389: ('Remote desktop exposure', 'Restrict RDP to approved administration paths; enable the vendor-recommended authentication controls.'),
               5900: ('Remote-control exposure', 'Review access controls and vendor-supported secure configuration; restrict network reachability.')}
    for port in sorted(open_ports & reviews.keys()):
        title, remedy = reviews[port]
        findings.append({'id': f'REVIEW-TCP-{port}', 'port': port, 'title': title, 'severity': 'Review',
                         'status': 'Configuration review', 'confidence': 'Open port observed',
                         'evidence': f'TCP {port} responded as open.',
                         'explanation': 'Port reachability alone does not identify a vulnerable product or prove an insecure configuration.',
                         'remediation': remedy, 'references': [], 'confirmed_exploitable': False})
    return findings


def elapsed_label(seconds):
    seconds = max(0, int(seconds))
    if seconds >= 86400:
        return f'{seconds // 86400}d {(seconds % 86400) // 3600}h'
    if seconds >= 3600:
        return f'{seconds // 3600}h {(seconds % 3600) // 60}m'
    return f'{seconds // 60}m {seconds % 60}s'


class ServiceWorker(QThread):
    ready = Signal(object)
    failed = Signal(str)
    def __init__(self, address, scope, ports, parent=None):
        super().__init__(parent)
        self.address, self.scope, self.ports = address, scope, list(ports)
        self.cancel = threading.Event()
    def stop(self):
        self.cancel.set()
    def run(self):
        process = None
        try:
            args = nmap_command(self.address, self.scope, self.ports)
            if self.cancel.is_set():
                return
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **hidden_options())
            deadline = time.monotonic() + 100
            while True:
                if self.cancel.is_set() or time.monotonic() > deadline:
                    process.kill(); process.communicate()
                    if not self.cancel.is_set():
                        raise ValueError('Service identification timed out; no result was recorded.')
                    return
                try:
                    out, err = process.communicate(timeout=.2)
                    break
                except subprocess.TimeoutExpired:
                    continue
            if process.returncode:
                raise ValueError('Nmap could not complete: ' + err.decode('utf-8', errors='replace')[:500])
            if not self.cancel.is_set():
                self.ready.emit(parse_nmap_xml(out, self.scope, self.address))
        except Exception as exc:
            self.failed.emit(str(exc))
        finally:
            if process and process.poll() is None:
                process.kill(); process.communicate()
