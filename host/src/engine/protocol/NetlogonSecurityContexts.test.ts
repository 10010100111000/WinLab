import { describe, expect, it } from 'vitest';
import type { RpcCallContext } from './RpcEngine';
import { NetlogonSessionMaterial, NETLOGON_NEG_SUPPORTS_AES, NETLOGON_NEG_SUPPORTS_PASSWORD_SET2,
  NETLOGON_NEG_SUPPORTS_SECURE_RPC, WORKSTATION_SECURE_CHANNEL } from './NetlogonNegotiation';
import { NetlogonAuthenticatorChain } from './NetlogonAuthenticator';
import { encodeNlAuthRequest, type NetlogonBindNames } from './NetlogonBindWire';
import { createClearNewPassword, NETLOGON_OPNUM, NTSTATUS, type PasswordSet2Request } from './NetlogonWire';
import { encryptNetlogonPassword } from './NetlogonSsp';
import { NetlogonSecurityContexts, type NetlogonGrantBinding } from './NetlogonSecurityContexts';

const associationId = 'netlogon-association';
const authContextId = 7;
const key = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
const seed = Uint8Array.from({ length: 8 }, (_, index) => index + 17);
const now = () => 1_800_000_000_000;
const flags = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC | NETLOGON_NEG_SUPPORTS_PASSWORD_SET2;
const names: NetlogonBindNames = {
  netbiosDomainName: 'CORP',
  netbiosComputerName: 'MEMBER01',
  dnsDomainName: 'corp.example.test',
  dnsHostName: 'member01.corp.example.test'
};
const binding: NetlogonGrantBinding = {
  ...names,
  labId: 'lab-1',
  memberMachineId: 'member-1',
  dcMachineId: 'dc-1',
  dcAddress: '192.0.2.10',
  port: 49160,
  memberTrustReferenceId: 'member-ref-1',
  dcTrustReferenceId: 'dc-ref-1',
  machineTrustPairId: 'pair-1',
  machineTrustGeneration: 1
};
const context = {
  labId: 'lab-1',
  associationId,
  correlationId: 'corr-netlogon-retirement',
  path: {
    sourceMachineId: 'member-1',
    sourceInterfaceId: 'member-nic',
    sourceAddress: '192.0.2.20',
    sourcePort: 49152,
    destinationMachineId: 'dc-1',
    destinationInterfaceId: 'dc-nic',
    destinationAddress: '192.0.2.10',
    destinationPort: 49160,
    segmentId: 'segment-1'
  }
} as unknown as RpcCallContext;

async function createHarness() {
  let accountGenerationCurrent = true;
  const serverContexts = new NetlogonSecurityContexts(now);
  const serverMaterial = new NetlogonSessionMaterial(key, seed);
  expect(serverContexts.stage(binding, serverMaterial, () => accountGenerationCurrent, flags, flags)).toBe(true);
  const serverSecurity = await serverContexts.accept(context, authContextId, encodeNlAuthRequest(names));
  if (!serverSecurity) throw new Error('Netlogon Privacy bind was rejected.');
  const clientMaterial = new NetlogonSessionMaterial(key, seed);
  const clientAuthenticator = await NetlogonAuthenticatorChain.fromNegotiatedMaterial(
    clientMaterial, associationId, 'client', now
  );
  const password = Uint8Array.of(0x41, 0x00);
  const clear = createClearNewPassword(password);
  const encrypted = await encryptNetlogonPassword(key, clear);
  const authenticator = await clientAuthenticator.createRequest(associationId);
  const request: PasswordSet2Request = {
    primaryName: '\\\\DC01',
    accountName: 'MEMBER01$',
    secureChannelType: WORKSTATION_SECURE_CHANNEL,
    computerName: 'MEMBER01',
    authenticator,
    clearNewPassword: encrypted
  };
  return {
    serverContexts, serverSecurity, clientAuthenticator, clientMaterial, clear, encrypted, password, request,
    invalidate: () => { accountGenerationCurrent = false; }
  };
}

describe('Netlogon secure-context retirement after PasswordSet2', () => {
  it('returns one final protected success response, then rejects the retired association', async () => {
    const h = await createHarness();
    try {
      const result = await h.serverContexts.setMachinePassword(context, h.request, () => true, async password => {
        expect(password).toEqual(h.password);
        h.invalidate();
        return NTSTATUS.STATUS_SUCCESS;
      });
      expect(result).toMatchObject({ ok: true, result: { status: NTSTATUS.STATUS_SUCCESS } });

      // The account generation changed inside the handler. Only the
      // PasswordSet2 response may bypass the now-stale account binding.
      expect(await h.serverContexts.validateAfterHandler(context, NETLOGON_OPNUM.PASSWORD_SET2)).toBe(true);
      h.serverContexts.afterResponse(context, NETLOGON_OPNUM.PASSWORD_SET2);
      expect(await h.serverContexts.validate(context)).toBe(false);
      expect(await h.serverContexts.validateAfterHandler(context, NETLOGON_OPNUM.PASSWORD_SET2)).toBe(false);
      expect(await h.serverContexts.getCapabilities(context, 'MEMBER01', 1, {
        credential: new Uint8Array(8), timestamp: 0
      })).toMatchObject({ ok: false, status: NTSTATUS.STATUS_ACCESS_DENIED });
    } finally {
      h.serverContexts.dispose();
      h.serverSecurity.dispose();
      h.clientAuthenticator.dispose();
      h.clientMaterial.dispose();
      h.clear.fill(0); h.encrypted.fill(0); h.password.fill(0);
    }
  });

  it('keeps a still-current secure channel alive when PasswordSet2 fails', async () => {
    const h = await createHarness();
    try {
      const result = await h.serverContexts.setMachinePassword(context, h.request, () => true,
        async () => NTSTATUS.STATUS_ACCESS_DENIED);
      expect(result).toMatchObject({ ok: true, result: { status: NTSTATUS.STATUS_ACCESS_DENIED } });
      expect(await h.serverContexts.validateAfterHandler(context, NETLOGON_OPNUM.PASSWORD_SET2)).toBe(true);
      h.serverContexts.afterResponse(context, NETLOGON_OPNUM.PASSWORD_SET2);
      expect(await h.serverContexts.validate(context)).toBe(true);

      await h.clientAuthenticator.verifyResponse(associationId, result.ok ? result.result.returnAuthenticator : {
        credential: new Uint8Array(8), timestamp: 0
      });
      const next = await h.clientAuthenticator.createRequest(associationId);
      const capabilities = await h.serverContexts.getCapabilities(context, 'MEMBER01', 1, next);
      expect(capabilities).toMatchObject({ ok: true, result: { capabilities: flags } });
      if (!capabilities.ok) throw new Error('The still-current channel did not answer GetCapabilities.');
      await h.clientAuthenticator.verifyResponse(associationId, capabilities.result.returnAuthenticator);
    } finally {
      h.serverContexts.dispose();
      h.serverSecurity.dispose();
      h.clientAuthenticator.dispose();
      h.clientMaterial.dispose();
      h.clear.fill(0); h.encrypted.fill(0); h.password.fill(0);
    }
  });
});
