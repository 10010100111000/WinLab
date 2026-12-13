import { describe, expect, it } from 'vitest';
import { decodeHttpRequest, decodeHttpResponse, encodeHttpResponse } from './HttpWire';

const encoder = new TextEncoder();

describe('Bounded Host HTTP/1.1 PDU codec', () => {
  it('parses a bounded HTTP/1.1 GET request and case-insensitive headers', () => {
    const request = decodeHttpRequest(encoder.encode(
      'GET /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\nauthorization: Negotiate YWJj\r\n\r\n'
    ));
    expect(request).toMatchObject({
      method: 'GET',
      target: '/__winlab/whoami',
      path: '/__winlab/whoami',
      host: 'web.corp.example.test',
      authorization: 'Negotiate YWJj'
    });
  });

  it('accepts an explicit default HTTP port and a zero-length request body', () => {
    const request = decodeHttpRequest(encoder.encode(
      'GET /__winlab/whoami?view=short HTTP/1.1\r\nHost: WEB.CORP.EXAMPLE.TEST:80\r\nContent-Length: 0\r\n\r\n'
    ));
    expect(request.host).toBe('web.corp.example.test');
  });

  it('encodes and decodes a bounded HTTP response with a body', () => {
    const body = encoder.encode('{"authenticated":true}');
    const response = decodeHttpResponse(encodeHttpResponse({
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body
    }));
    expect(response.status).toBe(200);
    expect(response.headers['content-type']).toBe('application/json; charset=utf-8');
    expect(response.headers['content-length']).toBe(String(body.length));
    expect(response.body).toEqual(body);
  });

  it('rejects duplicate, folded, body-bearing and unsupported HTTP requests', () => {
    const invalid = [
      'GET /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\nHost: other.corp.example.test\r\n\r\n',
      'GET /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\n Authorization: Negotiate YWJj\r\n\r\n',
      'POST /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\n\r\n',
      'GET /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\nContent-Length: 1\r\n\r\nx',
      'GET /__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\nTransfer-Encoding: chunked\r\n\r\n',
      'GET http://web.corp.example.test/__winlab/whoami HTTP/1.1\r\nHost: web.corp.example.test\r\n\r\n',
      'GET /__winlab/../admin HTTP/1.1\r\nHost: web.corp.example.test\r\n\r\n',
      'GET /__winlab/whoami HTTP/1.1\r\n\r\n'
    ];
    for (const value of invalid) {
      expect(() => decodeHttpRequest(encoder.encode(value))).toThrow();
    }
  });

  it('rejects invalid DNS label boundaries in the Host header', () => {
    for (const host of [
      'web..corp.example.test',
      'web.-corp.example.test',
      'web.corp-.example.test',
      '-web.corp.example.test',
      'web.corp.example.test-',
      'a'.repeat(64) + '.corp.example.test'
    ]) {
      expect(() => decodeHttpRequest(encoder.encode(
        'GET /__winlab/whoami HTTP/1.1\\r\\nHost: ' + host + '\\r\\n\\r\\n'
      ))).toThrow();
    }
  });

  it('rejects malformed response lengths and response header injection', () => {
    expect(() => decodeHttpResponse(encoder.encode(
      'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc'
    ))).toThrow(/Content-Length/);
    expect(() => encodeHttpResponse({
      status: 200,
      headers: { 'WWW-Authenticate': 'Negotiate\r\nX-Evil: yes' },
      body: new Uint8Array()
    })).toThrow(/header/);
  });
});
