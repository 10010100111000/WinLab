import type { KerberosApEngine } from './KerberosApEngine';
import { decodeKerberosGssApReq, encodeKerberosGssApRep } from './KerberosGssWire';
import { RPC_SECURITY_AUTHN_GSS_KERBEROS } from './RpcSecurityContext';
import type { RpcEndpoint, RpcInterface } from './RpcEngine';

/** Install a Host-owned RPC endpoint which authenticates its BIND with Kerberos GSS. */
export function createKerberosRpcEndpoint(
  endpoint: Omit<RpcEndpoint, 'interfaces' | 'onClose' | 'security'>,
  interfaces: readonly RpcInterface[],
  apEngine: KerberosApEngine,
  servicePrincipalName: string,
  protectedOpnums: readonly number[]
): RpcEndpoint {
  if (!servicePrincipalName || !interfaces.length || !protectedOpnums.length
    || new Set(protectedOpnums).size !== protectedOpnums.length
    || protectedOpnums.some(opnum => !Number.isInteger(opnum) || opnum < 0 || opnum > 65535)) {
    throw new Error('Invalid Kerberos RPC endpoint profile.');
  }
  return {
    ...endpoint,
    interfaces,
    security: {
      supportsHeaderSigning: true,
      authenticationServices: [RPC_SECURITY_AUTHN_GSS_KERBEROS],
      protectedOpnums,
      unprotectedOpnums: [],
      accept: async (context, authContextId, token, authenticationService) => {
        if (authenticationService !== RPC_SECURITY_AUTHN_GSS_KERBEROS) return null;
        let apReq: Uint8Array;
        try {
          apReq = decodeKerberosGssApReq(token);
        } catch {
          return null;
        }
        const accepted = await apEngine.authenticateRpc(
          context.labId,
          endpoint.machineId,
          servicePrincipalName,
          apReq,
          { associationId: context.associationId, contextId: authContextId }
        );
        if (!accepted.ok) return null;
        return {
          context: accepted.result.context,
          responseToken: encodeKerberosGssApRep(accepted.result.apRep),
          expiresAt: accepted.result.expiresAt,
          identity: {
            clientName: accepted.result.authentication.clientName,
            clientSid: accepted.result.authentication.clientSid,
            realm: accepted.result.authentication.realm,
            groupSids: accepted.result.authentication.groupSids,
            extraSids: accepted.result.authentication.extraSids,
            authorizationGroups: accepted.result.authentication.authorizationGroups
          }
        };
      },
      validate: async context => context.labId === endpoint.labId && await endpoint.available(context),
      close: () => {}
    }
  };
}
