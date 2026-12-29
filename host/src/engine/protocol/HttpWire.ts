// Bounded HTTP/1.1 request/response codec for the Host protocol service.
// This is one application PDU over the Host on-link TCP-PDU transport, not a
// TCP stream implementation. Request bodies and pipelining are unsupported.
import { KerberosDerError } from './KerberosDer';

const MAX_HTTP_PDU = 4280;
const MAX_HEADER_BYTES = 4096;
const MAX_HEADERS = 32;
const utf8 = new TextEncoder();
const ascii = new TextDecoder('utf-8', { fatal: true });

const REASONS: Record<number, string> = {
  200: 'OK',
  400: 'Bad Request',
  401: 'Unauthorized',
  404: 'Not Found',
  421: 'Misdirected Request',
  503: 'Service Unavailable'
};

export interface HttpWireRequest {
  method: 'GET';
  target: string;
  path: string;
  host: string;
  authorization?: string;
  headers: Record<string, string>;
}

export interface HttpWireResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

function requireHttp(condition: unknown, message: string): asserts condition {
  if (!condition) throw new KerberosDerError(message);
}

function findHeaderEnd(value: Uint8Array): number {
  for (let index = 0; index + 3 < value.length; index += 1) {
    if (value[index] === 13 && value[index + 1] === 10
      && value[index + 2] === 13 && value[index + 3] === 10) return index;
  }
  return -1;
}

function validDnsHost(value: string): boolean {
  return value.length > 0 && value.length <= 253
    && value.split('.').every(label =>
      label.length >= 1 && label.length <= 63
      && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

function decodeAscii(value: Uint8Array): string {
  for (const byte of value) requireHttp(byte <= 0x7f, 'HTTP v1 headers must use ASCII octets.');
  try { return ascii.decode(value); }
  catch { throw new KerberosDerError('HTTP header block is not valid ASCII.'); }
}

export function decodeHttpRequest(payload: Uint8Array): HttpWireRequest {
  requireHttp(payload instanceof Uint8Array && payload.length > 0 && payload.length <= MAX_HTTP_PDU,
    'HTTP request PDU is outside the supported size.');
  const end = findHeaderEnd(payload);
  requireHttp(end >= 0 && end <= MAX_HEADER_BYTES, 'HTTP request headers are missing or too large.');
  requireHttp(end + 4 === payload.length, 'HTTP request bodies are not supported.');
  const lines = decodeAscii(payload.slice(0, end)).split('\r\n');
  requireHttp(lines.length >= 1 && lines.length <= MAX_HEADERS + 1, 'HTTP request contains too many headers.');
  const requestLine = lines.shift()!;
  const parts = requestLine.split(' ');
  requireHttp(parts.length === 3 && parts[0] === 'GET' && parts[2] === 'HTTP/1.1',
    'Only HTTP/1.1 GET requests are supported.');
  const target = parts[1];
  requireHttp(target.startsWith('/') && !target.startsWith('//')
    && !/[\u0000-\u0020\u007f\\#]/.test(target) && target.length <= 2048,
    'HTTP request target is invalid.');
  const path = target.split('?', 1)[0];
  requireHttp(path.startsWith('/') && !path.includes('..'),
    'HTTP request path is invalid.');

  const headers: Record<string, string> = {};
  for (const line of lines) {
    requireHttp(line.length > 0 && !/^[ \t]/.test(line), 'HTTP obsolete folded headers are not supported.');
    const separator = line.indexOf(':');
    requireHttp(separator > 0, 'HTTP header line is malformed.');
    const name = line.slice(0, separator);
    const value = line.slice(separator + 1).trim();
    requireHttp(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name),
      'HTTP header name is invalid.');
    requireHttp(!/[\u0000-\u0008\u000a-\u001f\u007f]/.test(value) && value.length <= 4096,
      'HTTP header value contains invalid control characters or exceeds the supported size.');
    const key = name.toLowerCase();
    requireHttp(!Object.prototype.hasOwnProperty.call(headers, key), 'Duplicate HTTP headers are not supported.');
    headers[key] = value;
  }

  const hostHeader = headers.host;
  requireHttp(typeof hostHeader === 'string' && hostHeader.length > 0 && hostHeader.length <= 260,
    'HTTP/1.1 Host header is required.');
  requireHttp(!headers['transfer-encoding'], 'HTTP transfer encodings are not supported.');
  if (headers['content-length'] !== undefined) {
    requireHttp(headers['content-length'] === '0', 'HTTP request bodies are not supported.');
  }
  const hostMatch = /^([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::80)?$/i.exec(hostHeader);
  requireHttp(!!hostMatch && validDnsHost(hostMatch[1]), 'HTTP Host header must be a valid DNS host name on port 80.');
  return {
    method: 'GET',
    target,
    path,
    host: hostMatch![1].toLowerCase(),
    ...(headers.authorization ? { authorization: headers.authorization } : {}),
    headers
  };
}

export function encodeHttpResponse(response: HttpWireResponse): Uint8Array {
  requireHttp(response && Number.isInteger(response.status) && !!REASONS[response.status],
    'HTTP response status is not supported.');
  requireHttp(response.body instanceof Uint8Array && response.body.length <= MAX_HTTP_PDU,
    'HTTP response body exceeds the supported size.');
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(response.headers || {})) {
    requireHttp(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)
      && typeof value === 'string' && value.length <= 2048
      && !/[\r\n\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value),
      'HTTP response header is invalid.');
    const key = name.toLowerCase();
    requireHttp(!Object.prototype.hasOwnProperty.call(headers, key), 'Duplicate HTTP response headers are not supported.');
    headers[key] = value;
  }
  requireHttp(headers['content-length'] === undefined && headers.connection === undefined,
    'HTTP Content-Length and Connection are managed by the Host HTTP service.');
  const headerLines = [
    'HTTP/1.1 ' + response.status + ' ' + REASONS[response.status],
    ...Object.entries(headers).map(([name, value]) => name + ': ' + value),
    'Content-Length: ' + response.body.length,
    'Connection: close',
    '',
    ''
  ];
  const headerBytes = utf8.encode(headerLines.join('\r\n'));
  requireHttp(headerBytes.length + response.body.length <= MAX_HTTP_PDU,
    'HTTP response PDU exceeds the supported size.');
  const result = new Uint8Array(headerBytes.length + response.body.length);
  result.set(headerBytes);
  result.set(response.body, headerBytes.length);
  return result;
}

export function decodeHttpResponse(payload: Uint8Array): HttpWireResponse {
  requireHttp(payload instanceof Uint8Array && payload.length > 0 && payload.length <= MAX_HTTP_PDU,
    'HTTP response PDU is outside the supported size.');
  const end = findHeaderEnd(payload);
  requireHttp(end >= 0 && end <= MAX_HEADER_BYTES, 'HTTP response headers are missing or too large.');
  const lines = decodeAscii(payload.slice(0, end)).split('\r\n');
  requireHttp(lines.length >= 1 && lines.length <= MAX_HEADERS + 1, 'HTTP response contains too many headers.');
  const statusMatch = /^HTTP\/1\.1 ([1-5][0-9][0-9]) ([A-Za-z ]+)$/.exec(lines.shift()!);
  requireHttp(!!statusMatch, 'HTTP response status line is malformed.');
  const headers: Record<string, string> = {};
  for (const line of lines) {
    const separator = line.indexOf(':');
    requireHttp(separator > 0, 'HTTP response header line is malformed.');
    const key = line.slice(0, separator).toLowerCase();
    const value = line.slice(separator + 1).trim();
    requireHttp(!Object.prototype.hasOwnProperty.call(headers, key), 'Duplicate HTTP response headers are not supported.');
    headers[key] = value;
  }
  const body = payload.slice(end + 4);
  requireHttp(headers['content-length'] === String(body.length), 'HTTP response Content-Length does not match its body.');
  return { status: Number(statusMatch![1]), headers, body };
}
