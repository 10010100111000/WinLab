import { decodeRpc, encodeRpc, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';

export type RpcAuthBindPdu = Extract<RpcPdu, { type: 'bind' | 'bind_ack' }>;

export interface RpcAuthBind {
  pdu: RpcAuthBindPdu;
  authenticationService: number;
  authenticationLevel: number;
  authContextId: number;
  token: Uint8Array;
}

const HEADER_LENGTH = 16;
const AUTH_TRAILER_LENGTH = 8;
const view = (bytes: Uint8Array) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}
function validateAlignment(alignment: number): void {
  check(alignment === 4 || alignment === 16, 'Unsupported RPC authentication trailer alignment.');
}

/** Return the authn_service byte without interpreting the provider token. */
export function getRpcAuthService(packet: Uint8Array): number {
  check(packet instanceof Uint8Array && packet.length >= HEADER_LENGTH + AUTH_TRAILER_LENGTH + 1
    && packet.length <= RPC_MAX_FRAGMENT, 'Invalid RPC authentication packet length.');
  const header = view(packet);
  const fragmentLength = header.getUint16(8, true);
  const authLength = header.getUint16(10, true);
  const offset = fragmentLength - authLength - AUTH_TRAILER_LENGTH;
  check(fragmentLength === packet.length && authLength > 0 && offset >= HEADER_LENGTH,
    'RPC authentication trailer is outside the packet.');
  return packet[offset];
}

/**
 * Encode a connection-oriented BIND or BIND_ACK with a generic RPC auth_verifier.
 * The provider token is opaque here; Netlogon-specific bind tokens remain in
 * NetlogonBindWire, while Kerberos GSS uses the standard auth_type/auth_level
 * and context_id fields.
 */
export function encodeRpcAuthBind(
  pdu: RpcAuthBindPdu,
  authenticationService: number,
  authenticationLevel: number,
  authContextId: number,
  token: Uint8Array,
  alignment = 4
): Uint8Array {
  validateAlignment(alignment);
  check(Number.isInteger(authenticationService) && authenticationService >= 0 && authenticationService <= 255
    && Number.isInteger(authenticationLevel) && authenticationLevel >= 0 && authenticationLevel <= 255,
  'Invalid RPC authentication service or level.');
  check(Number.isInteger(authContextId) && authContextId >= 0 && authContextId <= 0xffffffff,
    'Invalid RPC authentication context ID.');
  check(token instanceof Uint8Array && token.length > 0, 'RPC authentication token is empty.');
  const plain = encodeRpc(pdu);
  const pad = (alignment - (plain.length % alignment)) % alignment;
  const trailerOffset = plain.length + pad;
  const fragmentLength = trailerOffset + AUTH_TRAILER_LENGTH + token.length;
  check(fragmentLength <= RPC_MAX_FRAGMENT && token.length <= 0xffff,
    'RPC authentication BIND exceeds the fragment limit.');
  const packet = new Uint8Array(fragmentLength);
  packet.set(plain);
  const header = view(packet);
  header.setUint16(8, fragmentLength, true);
  header.setUint16(10, token.length, true);
  const trailer = new Uint8Array(AUTH_TRAILER_LENGTH);
  trailer.set([authenticationService, authenticationLevel, pad, 0]);
  view(trailer).setUint32(4, authContextId, true);
  packet.set(trailer, trailerOffset);
  packet.set(token, trailerOffset + AUTH_TRAILER_LENGTH);
  plain.fill(0);
  trailer.fill(0);
  return packet;
}

export function decodeRpcAuthBind(packet: Uint8Array, alignment = 4): RpcAuthBind {
  validateAlignment(alignment);
  check(packet instanceof Uint8Array && packet.length >= HEADER_LENGTH + AUTH_TRAILER_LENGTH + 1
    && packet.length <= RPC_MAX_FRAGMENT, 'Invalid RPC authentication BIND length.');
  const header = view(packet);
  const fragmentLength = header.getUint16(8, true);
  const authLength = header.getUint16(10, true);
  const trailerOffset = fragmentLength - authLength - AUTH_TRAILER_LENGTH;
  check(fragmentLength === packet.length && authLength > 0 && trailerOffset >= HEADER_LENGTH
    && trailerOffset % alignment === 0, 'Invalid RPC authentication trailer offset.');
  const authenticationService = packet[trailerOffset];
  const authenticationLevel = packet[trailerOffset + 1];
  const pad = packet[trailerOffset + 2];
  check(pad < alignment && trailerOffset - pad >= HEADER_LENGTH,
    'Invalid RPC authentication padding.');
  const authContextId = view(packet).getUint32(trailerOffset + 4, true);
  const token = packet.slice(trailerOffset + AUTH_TRAILER_LENGTH);
  const plain = packet.slice(0, trailerOffset - pad);
  view(plain).setUint16(8, plain.length, true);
  view(plain).setUint16(10, 0, true);
  try {
    const pdu = decodeRpc(plain);
    check(pdu.type === 'bind' || pdu.type === 'bind_ack',
      'RPC authentication verifier is only valid on BIND or BIND_ACK.');
    return { pdu, authenticationService, authenticationLevel, authContextId, token };
  } finally {
    plain.fill(0);
  }
}
