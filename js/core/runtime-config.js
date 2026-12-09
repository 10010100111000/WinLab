/* Runtime deployment configuration.
 * Add the exact React Host origin(s) before deploying the Hosted Runtime.
 * Example: hostOrigins: ['https://adlab.example.com']
 */
(function () {
  'use strict';
  const current = window.WS_RUNTIME_CONFIG || {};
  window.WS_RUNTIME_CONFIG = {
    hostOrigins: Array.isArray(current.hostOrigins) ? current.hostOrigins.slice() : [],
    handshakeTimeoutMs: Number(current.handshakeTimeoutMs) > 0 ? Number(current.handshakeTimeoutMs) : 15000,
    requestTimeoutMs: Number(current.requestTimeoutMs) > 0 ? Number(current.requestTimeoutMs) : 15000
  };
})();
