import { describe, expect, it } from 'vitest';
import { logonFailureStatus, sensitivePrivilegesOf } from './LogonAuditStatus';

describe('logonFailureStatus (4625 Status/SubStatus)', () => {
  it('distinguishes unknown user from wrong password', () => {
    expect(logonFailureStatus('INVALID_CREDENTIALS', false))
      .toMatchObject({ status: '0xC000006D', subStatus: '0xC0000064' });
    expect(logonFailureStatus('INVALID_CREDENTIALS', true))
      .toMatchObject({ status: '0xC000006D', subStatus: '0xC000006A' });
    // Unknown existence: no specific substatus is invented.
    expect(logonFailureStatus('INVALID_CREDENTIALS').subStatus).toBe('0x0');
  });

  it('maps the modelled account states to their NTSTATUS substatuses', () => {
    expect(logonFailureStatus('ACCOUNT_DISABLED', true).subStatus)
      .toBe('0xC0000072');
    expect(logonFailureStatus('ACCOUNT_LOCKED', true).subStatus)
      .toBe('0xC0000234');
    expect(logonFailureStatus('PASSWORD_EXPIRED', true).subStatus)
      .toBe('0xC0000071');
    expect(logonFailureStatus('PASSWORD_MUST_CHANGE', true).subStatus)
      .toBe('0xC0000224');
    expect(logonFailureStatus('ACCOUNT_EXPIRED', true).subStatus)
      .toBe('0xC0000193');
  });

  it('puts logon-right and no-logon-server reasons in Status', () => {
    expect(logonFailureStatus('LOGON_TYPE_NOT_GRANTED', true))
      .toMatchObject({ status: '0xC000015B', subStatus: '0x0' });
    expect(logonFailureStatus('NO_LOGON_SERVERS'))
      .toMatchObject({ status: '0xC000005E', subStatus: '0x0' });
  });
});

describe('sensitivePrivilegesOf (4672 PrivilegeList)', () => {
  it('keeps only sensitive privileges, in canonical order', () => {
    expect(sensitivePrivilegesOf([
      'SeChangeNotifyPrivilege', 'SeDebugPrivilege',
      'SeMachineAccountPrivilege', 'SeBackupPrivilege'
    ])).toEqual(['SeBackupPrivilege', 'SeDebugPrivilege']);
    expect(sensitivePrivilegesOf(['SeChangeNotifyPrivilege'])).toEqual([]);
  });
});
