/* DNS protocol client bound to this machine. */
(function () {
  'use strict';
  const WS = window.WS;

  function engineResult(response) {
    if (!response?.ok) throw Object.assign(new Error(response?.error?.message || 'DNS request failed.'), { code: response?.error?.code });
    return response.result;
  }

  WS.protocol = Object.assign(WS.protocol || {}, {
    dns: {
      resolve(name, type = 'A', server) {
        const machineId = WS.kvm.machine().id;
        return WS.runtime.requestEngine({
          engine: 'protocol',
          operation: 'dns.resolve',
          target: { machineId },
          arguments: { name, type: String(type).toUpperCase(), ...(server ? { server } : {}) }
        }).then(engineResult);
      },
      admin(operation, serviceInstanceId, args = {}) {
        const machineId = WS.kvm.machine().id;
        return WS.runtime.requestEngine({
          engine: 'protocol',
          operation,
          target: { machineId, ...(serviceInstanceId ? { serviceInstanceId } : {}) },
          arguments: args
        }).then(engineResult);
      },
      syncService() {
        const installed = WS.features.isInstalled('DNS');
        const status = WS.svc.isRunning('DNS') ? 'running' : 'stopped';
        return this.admin('dns.service.sync', undefined, { installed, status });
      },
      listServices() {
        return this.admin('service.list');
      },
      listZones(serviceInstanceId) {
        return this.admin('dns.zone.list', serviceInstanceId);
      },
      createZone(serviceInstanceId, name, fileName) {
        return this.admin('dns.zone.create', serviceInstanceId, { name, ...(fileName ? { fileName } : {}) });
      },
      deleteZone(serviceInstanceId, zoneId) {
        return this.admin('dns.zone.delete', serviceInstanceId, { zoneId });
      },
      pauseZone(serviceInstanceId, zoneId) {
        return this.admin('dns.zone.pause', serviceInstanceId, { zoneId });
      },
      resumeZone(serviceInstanceId, zoneId) {
        return this.admin('dns.zone.resume', serviceInstanceId, { zoneId });
      },
      listRecords(serviceInstanceId, zoneId, filters = {}) {
        return this.admin('dns.record.list', serviceInstanceId, { zoneId, ...filters });
      },
      addRecord(serviceInstanceId, zoneId, record) {
        return this.admin('dns.record.add', serviceInstanceId, { zoneId, record });
      },
      updateRecord(serviceInstanceId, zoneId, recordId, changes) {
        return this.admin('dns.record.update', serviceInstanceId, { zoneId, recordId, changes });
      },
      removeRecord(serviceInstanceId, zoneId, recordId) {
        return this.admin('dns.record.remove', serviceInstanceId, { zoneId, recordId });
      },
      listForwarders(serviceInstanceId) {
        return this.admin('dns.forwarder.list', serviceInstanceId);
      },
      setForwarders(serviceInstanceId, forwarders) {
        return this.admin('dns.forwarder.set', serviceInstanceId, { forwarders });
      },
      listConditionalForwarders(serviceInstanceId) {
        return this.admin('dns.conditional-forwarder.list', serviceInstanceId);
      },
      setConditionalForwarder(serviceInstanceId, domainName, servers) {
        return this.admin('dns.conditional-forwarder.set', serviceInstanceId, { domainName, servers });
      },
      removeConditionalForwarder(serviceInstanceId, domainName) {
        return this.admin('dns.conditional-forwarder.remove', serviceInstanceId, { domainName });
      }
    }
  });

  function syncDnsService() {
    WS.protocol.dns.syncService().catch(WS.runtime.reportError);
  }

  WS.features.on('install', featureId => {
    if (featureId === 'DNS') syncDnsService();
  });
  WS.features.on('uninstall', featureId => {
    if (featureId === 'DNS') syncDnsService();
  });
  WS.svc.on('status', serviceName => {
    if (serviceName === 'DNS') syncDnsService();
  });
  WS.sys.on('boot', syncDnsService);
})();
