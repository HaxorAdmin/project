"""Security-review and nearby-awareness pages for the Qt workspace."""
from __future__ import annotations
import json
from pathlib import Path
from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QLineEdit,QComboBox,QCheckBox,
    QPlainTextEdit,QSplitter,QFileDialog,QMessageBox,QInputDialog,QDialog,QDialogButtonBox,QProgressBar)
from .widgets import Table,label,button
from .security import ServiceWorker,parse_nmap_xml,MAX_XML,services_from_web,elapsed_label
from .nearby import NearbyWorker
from .advisories import parse_nvd_catalog,MAX_CATALOG
from .router_evidence import parse_router_csv,MAX_ROUTER_CSV
from .discovery import parse_ports

class ImportWorker(QThread):
    ready=Signal(object)
    failed=Signal(str)
    def __init__(self,path,scope,parent,parser=parse_nmap_xml,max_bytes=MAX_XML):
        super().__init__(parent);self.path=path;self.scope=scope;self.parser=parser;self.max_bytes=max_bytes
    def run(self):
        try:
            with open(self.path,'rb') as f:raw=f.read(self.max_bytes+1)
            self.ready.emit(self.parser(raw,self.scope))
        except Exception as exc:self.failed.emit(str(exc))
    def stop(self):pass

class AdvancedWorkspace:
    def __init__(self,window):
        self.window=window;self.service_worker=None;self.radio_worker=None;self.import_worker=None
        self.radio_records=[];self.radio_note='';self.workers=[]
    def security_page(self,v):
        intro=label('Identify services on one authorized device, then review evidence, candidate advisories and fixes.','muted');v.addWidget(intro)
        self.target=QLineEdit();self.target.setPlaceholderText('Selected private IPv4 device')
        self.ports=QLineEdit('21,22,23,80,443,445,3389,5900,8080,8443');self.ports.setMaximumWidth(420)
        h=QHBoxLayout();h.addWidget(label('DEVICE','eyebrow'));h.addWidget(self.target);h.addWidget(label('TCP PORTS','eyebrow'));h.addWidget(self.ports);v.addLayout(h)
        self.authorized=QCheckBox('I own this device or have permission to assess it in the selected subnet.');v.addWidget(self.authorized)
        h=QHBoxLayout();self.identify_button=button('Identify services',self.identify,'primary');self.import_button=button('Import Nmap XML',self.import_xml);h.addWidget(self.identify_button);h.addWidget(self.import_button);h.addWidget(button('Import CVE catalog',self.import_catalog));h.addWidget(button('Router event CSV',self.import_router));h.addWidget(button('Stop identification',self.stop_service));h.addStretch();h.addWidget(button('Refresh findings',self.refresh));v.addLayout(h)
        self.activity=QProgressBar();self.activity.setRange(0,0);self.activity.setFixedHeight(4);self.activity.setTextVisible(False);self.activity.hide();v.addWidget(self.activity)
        self.status=label('Ready. Nmap is optional and installed separately. XML import works without Nmap.','muted');v.addWidget(self.status)
        self.search=QLineEdit();self.search.setPlaceholderText('Search address, CVE, evidence, severity or review state...');v.addWidget(self.search)
        self.findings=Table(['IPv4','TCP','Finding','Severity','Evidence status','Your review','Evidence time (UTC)']);self.search.textChanged.connect(self.findings.proxy.set_term)
        self.detail=QPlainTextEdit();self.detail.setReadOnly(True);self.detail.setPlaceholderText('Select a finding to read its evidence, limitations and remediation.')
        splitter=QSplitter();splitter.addWidget(self.findings);splitter.addWidget(self.detail);splitter.setStretchFactor(0,3);splitter.setStretchFactor(1,2);v.addWidget(splitter,1)
        self.findings.selectionModel().selectionChanged.connect(lambda *_:self.show_finding())
        h=QHBoxLayout();h.addWidget(button('Record review decision',self.review));h.addWidget(button('Show service evidence',self.show_services));h.addStretch();v.addLayout(h)
        self.catalog_coverage=label('Advisory coverage: 3 bundled rules plus imported NVD application-CPE candidates. No match is not proof of security.','muted');v.addWidget(self.catalog_coverage)
    def nearby_page(self,v):
        v.addWidget(label('Observe Wi-Fi access points and discoverable Bluetooth LE advertisements using this computer’s adapters.','muted'))
        self.radio_authorized=QCheckBox('Use my local wireless adapters for nearby awareness; do not connect to or control other devices.');v.addWidget(self.radio_authorized)
        h=QHBoxLayout();self.wifi_button=button('List Wi-Fi access points',lambda:self.observe('wifi'),'primary');self.ble_button=button('Observe Bluetooth LE · 8s',lambda:self.observe('ble'));h.addWidget(self.wifi_button);h.addWidget(self.ble_button);h.addWidget(button('Stop observation',self.stop_radio));h.addStretch();h.addWidget(button('Saved observations',self.saved_radio));v.addLayout(h)
        self.radio_activity=QProgressBar();self.radio_activity.setRange(0,0);self.radio_activity.setFixedHeight(4);self.radio_activity.setTextVisible(False);self.radio_activity.hide();v.addWidget(self.radio_activity)
        self.radio_status=label('No radio observation started. Hardware and OS permissions are required.','muted');v.addWidget(self.radio_status)
        self.radio_table=Table(['Observation type','Advertised name','Address / identifier','Signal','Channel','Source']);self.radio_table.fill([]);v.addWidget(self.radio_table,1)
        self.radio_details=QPlainTextEdit();self.radio_details.setReadOnly(True);self.radio_details.setMaximumHeight(150);v.addWidget(self.radio_details)
        self.radio_table.selectionModel().selectionChanged.connect(lambda *_:self.show_radio())
        v.addWidget(label('This cannot detect every powered camera, AC, fan or car. Non-networked, silent and non-advertising devices remain invisible. An access point is not a client-device inventory; names, MACs and RSSI do not prove product identity, ownership or distance.','muted'))
    def refresh(self):
        if not hasattr(self,'findings'):return
        self.catalog_coverage.setText(f'Coverage: 3 bundled rules + {len(self.window.store.catalog())} imported NVD advisories. Application-CPE/version matching is partial; configuration, backports and unknown firmware remain unverified.')
        previous=self.findings.selected()
        rows=self.window.store.security_rows(self.window.scope_edit.text().strip() or self.window.active_scope or None)
        self.findings.fill([[f['ip'],f['port'],f['id']+' · '+f['title'],f['severity'],f['status'],f['review']['status'],f['observed_at']] for f in rows],rows)
        if previous:
            key=lambda f:(f['scope'],f['ip'],f['id'],f['port'])
            index=next((i for i,f in enumerate(rows) if key(f)==key(previous)),None)
            if index is not None:
                proxy=self.findings.proxy.mapFromSource(self.findings.data_model.index(index,0))
                if proxy.row()>=0:self.findings.selectRow(proxy.row())
    def choose_asset(self,asset):
        self.target.setText(asset['ip']);self.window.navigate(5);self.refresh()
    def identify(self):
        w=self.window
        if w.running or self.service_worker or self.import_worker:
            w.error('Finish the active discovery or service task first.');return
        if not self.authorized.isChecked():w.error('Confirm permission for the selected device before identifying services.');return
        try:
            from .security import nmap_command
            ports=parse_ports(self.ports.text());scope=w.scope_edit.text().strip();address=self.target.text().strip()
            nmap_command(address,scope,ports)
        except Exception as exc:w.error(exc);return
        w.repeat_timer.stop();self.status.setText('Identifying selected TCP services. Version probes may affect fragile devices; stop if unexpected behavior occurs.')
        self.service_worker=ServiceWorker(address,scope,ports,w);self._start(self.service_worker,'service_worker',lambda data:self.record_services(scope,data))
    def import_xml(self):
        w=self.window
        if w.running or self.import_worker or self.service_worker:w.error('Finish the current discovery or service task first.');return
        if not self.authorized.isChecked():w.error('Confirm permission to import evidence for this subnet.');return
        path,_=QFileDialog.getOpenFileName(w,'Import authorized service evidence','','Nmap XML (*.xml)')
        if not path:return
        scope=w.scope_edit.text().strip();self.status.setText('Importing scoped XML evidence...');self.import_worker=ImportWorker(path,scope,w)
        self._start(self.import_worker,'import_worker',lambda data:self.record_services(scope,data))
    def _start(self,worker,attribute,callback):
        self.workers.append(worker)
        def ready(data):
            try:callback(data)
            except Exception as exc:self.window.error(str(exc))
        worker.ready.connect(ready)
        def failed(message):
            if attribute=='radio_worker':self.radio_status.setText(message)
            else:self.status.setText(message)
            self.window.error(message)
        worker.failed.connect(failed)
        def finished():
            setattr(self,attribute,None)
            if worker in self.workers:self.workers.remove(worker)
            worker.deleteLater()
            if attribute!='radio_worker':self.status.setText('Ready. Completed imports and observations are saved. Failed or cancelled tasks do not create service assessments.')
            self.activity.setVisible(self.service_worker is not None or self.import_worker is not None);self.radio_activity.setVisible(self.radio_worker is not None)
            self.identify_button.setEnabled(self.service_worker is None and self.import_worker is None)
            self.import_button.setEnabled(self.service_worker is None and self.import_worker is None)
            self.wifi_button.setEnabled(self.radio_worker is None);self.ble_button.setEnabled(self.radio_worker is None)
            if self.window.closing:self.window.close()
        worker.finished.connect(finished)
        self.activity.setVisible(self.service_worker is not None or self.import_worker is not None);self.radio_activity.setVisible(self.radio_worker is not None)
        self.identify_button.setEnabled(self.service_worker is None and self.import_worker is None);self.import_button.setEnabled(self.service_worker is None and self.import_worker is None)
        if attribute=='radio_worker':self.wifi_button.setEnabled(False);self.ble_button.setEnabled(False)
        worker.start()
    def import_catalog(self):
        if self.import_worker or self.service_worker or self.window.running:self.window.error('Finish the current task first.');return
        path,_=QFileDialog.getOpenFileName(self.window,'Import an NVD 2.0 JSON subset','','JSON (*.json)')
        if not path:return
        self.import_worker=ImportWorker(path,'',self.window,parser=lambda raw,_:parse_nvd_catalog(raw),max_bytes=MAX_CATALOG)
        self._start(self.import_worker,'import_worker',self.record_catalog)
    def record_catalog(self,records):
        self.window.store.save_catalog(records);self.refresh();self.window.statusBar().showMessage(f'Imported {len(records)} NVD application advisories. Candidate matches require verification.')
    def import_router(self):
        if self.import_worker or self.service_worker or self.window.running:self.window.error('Finish the current task first.');return
        if not self.authorized.isChecked():self.window.error('Confirm permission for the subnet before importing router evidence.');return
        path,_=QFileDialog.getOpenFileName(self.window,'Import router/DHCP event evidence','','CSV (*.csv)')
        if not path:return
        scope=self.window.scope_edit.text().strip();self.import_worker=ImportWorker(path,scope,self.window,parser=parse_router_csv,max_bytes=MAX_ROUTER_CSV)
        self._start(self.import_worker,'import_worker',lambda records:self.record_router(scope,records))
    def record_router(self,scope,records):
        self.window.store.save_router_events(scope,records);self.window.statusBar().showMessage(f'Saved {len(records)} router events. DHCP lease time is not a network connection timestamp.')
    def record_services(self,scope,data):
        self.window.store.save_assessments(scope,data);self.refresh();self.window.statusBar().showMessage(f'Saved service evidence for {len(data)} device address(es).')
    def stop_service(self):
        if self.service_worker:self.service_worker.stop();self.status.setText('Stopping selected-device identification...')
    def show_finding(self):
        finding=self.findings.selected()
        if not finding:return
        self.detail.setPlainText('\n\n'.join([finding['id']+' · '+finding['title'],finding['status'],
            'Evidence: '+finding['evidence'],'Meaning: '+finding['explanation'],'Recommended action: '+finding['remediation'],
            'References:\n'+'\n'.join(finding['references']),'Review: '+finding['review']['status']+'\n'+finding['review'].get('notes',''),
            'No exploitation or authenticated package verification was performed.']))
    def review(self):
        f=self.findings.selected()
        if not f:self.window.error('Select a finding first.');return
        state,ok=QInputDialog.getItem(self.window,'Finding review','Record your decision',['Unreviewed','Investigating','Remediated','Accepted risk','False positive'],0,False)
        if not ok:return
        notes,ok=QInputDialog.getMultiLineText(self.window,'Review evidence','Add patch/package evidence or your review rationale:',f['review'].get('notes',''))
        if ok:self.window.store.review_finding(f,state,notes);self.refresh()
    def show_services(self):
        address=self.target.text().strip();scope=self.window.scope_edit.text().strip();saved=self.window.store.latest_assessment(scope,address)
        if not saved:self.window.error('Select an assessed address or import/identify service evidence first.');return
        d=QDialog(self.window);d.setWindowTitle('Reported service versions · '+address);d.resize(950,600);v=QVBoxLayout(d)
        text=QPlainTextEdit();text.setReadOnly(True);text.setPlainText(json.dumps(saved,indent=2));v.addWidget(text);v.addWidget(button('Close',d.accept));d.exec()
    def observe(self,mode):
        if self.radio_worker:return
        if not self.radio_authorized.isChecked():self.window.error('Confirm use of your local wireless adapters first.');return
        self.radio_status.setText('Observing Bluetooth LE advertisements...' if mode=='ble' else 'Reading the OS Wi-Fi access-point list...')
        self.radio_worker=NearbyWorker(mode,self.window);self._start(self.radio_worker,'radio_worker',lambda result:self.record_radio(mode,result))
    def record_radio(self,mode,result):
        self.window.store.save_nearby(mode,result);self.show_radio_result(result)
    def show_radio_result(self,result):
        self.radio_records=result['records'];self.radio_note=result['note'];self.radio_status.setText(f"{len(self.radio_records)} observations · "+self.radio_note)
        self.radio_table.fill([[r['kind'],r['name'],r['address'],r['signal'],r['channel'],r['source']] for r in self.radio_records],self.radio_records)
        self.radio_details.setPlainText(self.radio_note)
    def show_radio(self):
        record=self.radio_table.selected()
        if record:self.radio_details.setPlainText(json.dumps(record,indent=2)+'\n\n'+self.radio_note)
    def saved_radio(self):
        batches=self.window.store.nearby_history()
        if not batches:self.window.error('No saved nearby observation batches.');return
        choices=[f"{b['time']} · {b['kind']} · {len(b['records'])} observations" for b in batches]
        selected,ok=QInputDialog.getItem(self.window,'Saved nearby observations','Choose a recorded batch',choices,0,False)
        if ok:
            b=batches[choices.index(selected)];self.show_radio_result({'records':b['records'],'note':b['note']})
    def stop_radio(self):
        if self.radio_worker:self.radio_worker.stop();self.radio_status.setText('Stopping observation; waiting for the OS operation to finish...')
    def close_pending(self):
        active=[w for w in self.workers if w.isRunning()]
        for worker in active:worker.stop()
        return bool(self.workers)
