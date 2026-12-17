#!/usr/bin/env python3
import time
import threading
import os
import requests
import udi_interface as udi

LOGGER = udi.LOGGER
VERSION = '0.1.0'

class Managed(udi.Node):
    id = 'managed'
    drivers = [{'driver': 'ST', 'value': 0, 'uom': 25}, {'driver': 'GV1', 'value': 0, 'uom': 58}]
    def __init__(self, poly, primary, address, name, manager, slot):
        super().__init__(poly, primary, address, name)
        self.manager, self.slot = manager, slot
    def start_plugin(self, command): self.manager.control(self.slot, 'start')
    def stop_plugin(self, command): self.manager.control(self.slot, 'stop')
    def restart_plugin(self, command): self.manager.control(self.slot, 'restart')
    def query(self, command=None): self.manager.refresh()
    commands = {'START': start_plugin, 'STOP': stop_plugin, 'RESTART': restart_plugin, 'QUERY': query}

class Manager(udi.Node):
    id = 'manager'
    drivers = [{'driver': 'ST', 'value': 0, 'uom': 25}, {'driver': 'GV1', 'value': 0, 'uom': 56}]
    def __init__(self, poly):
        super().__init__(poly, 'manager', 'manager', 'Plugin Manager')
        self.poly = poly
        self.records = {}
        self.lock = threading.RLock()
        self.last_action = {}
        self.last_response = 0
        self.own_slot = None
        self.pending = set()
        self.params = udi.Custom(poly, 'customparams')
        poly.subscribe(poly.START, self.start, self.address)
        poly.subscribe(poly.POLL, self.poll)
        poly.subscribe(poly.NSINFO, self.info)
        poly.subscribe(poly.CUSTOMPARAMS, self.configure)
    def configure(self, data):
        self.params.load(data)
    def start(self):
        self.refresh()
    def refresh(self):
        self.poly.send({'getNsInfo': {}}, 'system')
    def poll(self, polltype):
        if 'shortPoll' in polltype:
            if self.last_response and time.monotonic() - self.last_response > 180:
                self.setDriver('ST', 0)
                for node in self.poly.getNodes().values():
                    if isinstance(node, Managed): node.setDriver('ST', 0)
            self.refresh()
    def info(self, data):
        if not isinstance(data, list):
            LOGGER.warning('Unexpected NSINFO format: %s', type(data).__name__)
            return
        with self.lock:
            records = {int(r['profileNum']): r for r in data if isinstance(r, dict) and 'profileNum' in r}
            # Identify ourselves by the unique controller node address, not by display name.
            matches = [s for s,r in records.items() if any(isinstance(n,dict) and str(n.get('address','')).split('_')[-1]=='manager' for n in (r.get('nodes') or [])) and r.get('name') == 'Plugin Manager']
            self.own_slot = matches[0] if len(matches)==1 else None
            self.records = records
            self.last_response = time.monotonic()
            for slot, r in records.items():
                if slot == self.own_slot: continue
                address = 'pm%03d' % slot
                node = self.poly.getNode(address)
                if node is None:
                    if address in self.pending: continue
                    self.pending.add(address)
                    node = Managed(self.poly, self.address, address, ('%s - %s' % (slot, r.get('name','Plugin')))[:64], self, slot)
                    try: self.poly.addNode(node)
                    finally: self.pending.discard(address)
                state = 1 if not r.get('enabled') else {0:2,1:3,2:4}.get(r.get('connected'),0)
                started = r.get('timeStarted')
                uptime = max(0, int(time.time()-started/1000)) if state == 3 and isinstance(started,(int,float)) else 0
                node.setDriver('ST', state)
                node.setDriver('GV1', uptime)
            for node in self.poly.getNodes().values():
                if isinstance(node, Managed) and node.slot not in records:
                    node.setDriver('ST', 0)
                    node.setDriver('GV1', 0)
            self.setDriver('ST', 1)
            self.setDriver('GV1', len(records) - int(self.own_slot in records))
    def control(self, slot, action):
        # Use only a separately authorized administrator token, never IoX plugin credentials.
        if str(self.params.get('enable_control','false')).lower() != 'true':
            LOGGER.warning('Management commands disabled; monitoring remains active')
            return
        token = os.environ.get('PLUGIN_MANAGER_ADMIN_TOKEN','')
        ca = os.environ.get('PLUGIN_MANAGER_CA','')
        if not token or not ca:
            LOGGER.warning('Administrator authorization and trusted CA are required')
            return
        with self.lock:
            if self.own_slot is None or slot == self.own_slot or slot not in self.records or time.monotonic()-self.last_response > 180:
                LOGGER.warning('Management command blocked: unknown, stale or self target')
                return
            if time.monotonic()-self.last_action.get(slot,-1000) < 120:
                LOGGER.warning('Management command blocked by 120-second cooldown')
                return
            self.last_action[slot] = time.monotonic()
        try:
            response = requests.post('https://127.0.0.1/api/plugin/%d/%s' % (slot,action), headers={'Authorization':'Bearer '+token}, verify=ca, timeout=15, allow_redirects=False)
            LOGGER.info('Plugin %d %s HTTP status %d',slot,action,response.status_code)
        except requests.RequestException:
            LOGGER.error('Management request failed; check authorization and TLS configuration')
        finally:
            self.refresh()
    def query(self, command=None): self.refresh()
    commands = {'QUERY': query}

if __name__ == '__main__':
    poly = udi.Interface([])
    poly.start(VERSION)
    manager = Manager(poly)
    poly.addNode(manager)
    poly.ready()
    poly.runForever()
