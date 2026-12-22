"""Opt-in local radio awareness. Advertisements are not device ownership or distance."""
from __future__ import annotations
import asyncio
import os
import re
import shutil
from PySide6.QtCore import QThread, Signal
from .discovery import command, utc


def wifi_windows(text):
    rows = []
    ssid = ''
    auth = ''
    current = None
    for line in text.splitlines():
        m = re.match(r'\s*SSID\s+\d+\s*:\s*(.*)', line)
        if m:
            ssid = m[1].strip()[:255]
        m = re.match(r'\s*Authentication\s*:\s*(.*)', line, re.I)
        if m:
            auth = m[1].strip()[:100]
        m = re.match(r'\s*BSSID\s+\d+\s*:\s*([0-9a-f:]{17})', line, re.I)
        if m:
            current = {'kind': 'Wi-Fi access point', 'address': m[1].upper(), 'name': ssid or 'Hidden SSID',
                       'signal': '', 'channel': '', 'security': auth, 'source': 'Windows WLAN listing', 'observed_at': utc()}
            rows.append(current)
        if current:
            for field, label in [('signal', 'Signal'), ('channel', 'Channel')]:
                m = re.match(r'\s*' + label + r'\s*:\s*(.*)', line, re.I)
                if m:
                    current[field] = m[1].strip()[:100]
    return rows


def split_nmcli(line):
    fields, current, escaped = [], '', False
    for char in line:
        if escaped:
            current += char; escaped = False
        elif char == '\\':
            escaped = True
        elif char == ':':
            fields.append(current); current = ''
        else:
            current += char
    fields.append(current)
    return fields


def wifi_linux(text):
    rows = []
    for line in text.splitlines():
        fields = split_nmcli(line)
        if len(fields) != 5 or not re.fullmatch(r'[0-9a-f:]{17}', fields[1], re.I):
            continue
        rows.append({'kind': 'Wi-Fi access point', 'name': fields[0][:255] or 'Hidden SSID',
                     'address': fields[1].upper(), 'channel': fields[2][:30], 'signal': fields[3][:30] + '%',
                     'security': fields[4][:100], 'source': 'NetworkManager cached listing', 'observed_at': utc()})
    return rows


def wifi_observations():
    if os.name == 'nt':
        code, out, error = command(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'], 12)
        if code:
            raise ValueError('Windows WLAN data unavailable: ' + (error or out)[:250])
        rows = wifi_windows(out)
        note = 'Windows access-point list. Location permission, adapter state and localized output can limit results.'
    else:
        binary = shutil.which('nmcli')
        if not binary:
            raise ValueError('NetworkManager nmcli is unavailable. This environment cannot list Wi-Fi access points.')
        code, out, error = command([binary, '--terse', '--escape', 'yes', '--fields', 'SSID,BSSID,CHAN,SIGNAL,SECURITY',
                                    'device', 'wifi', 'list', '--rescan', 'no'], 12)
        if code:
            raise ValueError('Wi-Fi data unavailable: ' + (error or out)[:250])
        rows = wifi_linux(out)
        note = 'Cached NetworkManager access points; this action does not force a new Wi-Fi scan.'
    return {'records': rows, 'note': note + ' Access points are not a list of all nearby client devices.'}


async def ble_observations(cancel, timeout=8):
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        raise ValueError('Bluetooth support needs the bundled bleak dependency; reinstall requirements.txt for source use.') from exc
    records = {}
    def detected(device, advertisement):
        if len(records) >= 1000 and device.address not in records:
            return
        previous = records.get(device.address, {})
        now = utc()
        records[device.address] = {'kind': 'Bluetooth LE advertisement', 'address': str(device.address)[:200],
            'name': (advertisement.local_name or device.name or 'Unnamed advertiser')[:255],
            'signal': f'{advertisement.rssi} dBm', 'channel': '', 'security': 'Not assessed',
            'service_uuids': list(advertisement.service_uuids)[:32],
            'manufacturer_ids': sorted(advertisement.manufacturer_data)[:32],
            'source': 'BLE advertisement', 'first_seen': previous.get('first_seen', now), 'observed_at': now}
    async with BleakScanner(detection_callback=detected):
        for _ in range(int(timeout * 10)):
            if cancel.is_set():
                break
            await asyncio.sleep(.1)
    return {'records': list(records.values()),
            'note': 'Eight-second Bluetooth LE observation. Scan requests may be sent; no pairing, GATT connection or authentication is attempted. '
                    'Randomized addresses, radio state and permissions affect visibility. RSSI does not establish distance or product identity.'}


class NearbyWorker(QThread):
    ready = Signal(object)
    failed = Signal(str)
    def __init__(self, mode, parent=None):
        super().__init__(parent)
        import threading
        self.mode = mode
        self.cancel = threading.Event()
    def stop(self):
        self.cancel.set()
    def run(self):
        try:
            if not self.cancel.is_set():
                result = asyncio.run(ble_observations(self.cancel)) if self.mode == 'ble' else wifi_observations()
                self.ready.emit(result)
        except Exception as exc:
            self.failed.emit('Nearby observation unavailable: ' + str(exc))
