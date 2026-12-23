// Common message-protection contract for connection-oriented RPC security providers.
// Provider-specific token negotiation remains outside this interface; Netlogon and
// Kerberos GSS establish their own contexts before protected request/response PDUs.
export type RpcSecurityProtection = 'integrity' | 'privacy';
export type RpcSecurityRole = 'client' | 'server';

export const RPC_SECURITY_AUTHN_GSS_KERBEROS = 0x10;
export const RPC_SECURITY_AUTHN_NETLOGON = 0x44;

export interface RpcSecurityHeader {
  pduHeader: Uint8Array;
  secTrailer: Uint8Array;
}

export interface RpcProtectedMessage {
  data: Uint8Array;
  token: Uint8Array;
}

export interface RpcSecurityContext {
  readonly contextId: number;
  readonly protection: RpcSecurityProtection;
  readonly role: RpcSecurityRole;
  readonly authenticationService: number;
  readonly disposed: boolean;
  getTokenLength(protectedMessageLength: number): number;
  getRpcPaddingLength(pduLength: number): number;
  getRpcTrailerAlignment(): number;
  dispose(): void;
  assertBinding(associationId: string): void;
  protect(
    associationId: string,
    message: Uint8Array,
    rpcProtection?: RpcSecurityHeader
  ): Promise<RpcProtectedMessage>;
  unprotect(
    associationId: string,
    message: Uint8Array,
    signature: Uint8Array,
    rpcProtection?: RpcSecurityHeader
  ): Promise<Uint8Array>;
}
