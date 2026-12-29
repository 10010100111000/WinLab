/* Runtime deployment configuration.
 * Add the exact React Host origin(s) before deploying the Hosted Runtime.
 * Example: hostOrigins: ['https://adlab.example.com']
 */
(function () {
  'use strict';
  const current = window.WS_RUNTIME_CONFIG || {};
  window.WS_RUNTIME_CONFIG = {
    // Local Vite Host defaults; replace/add the exact production Host origin before deployment.
    hostOrigins: Array.isArray(current.hostOrigins)
      ? current.hostOrigins.slice()
      : ['http://localhost:5173', 'http://127.0.0.1:5173', 'https://winlab-dusky.vercel.app'],
    hostOriginPatterns: ['^https://winlab(-[a-z0-9-]+)?\\.vercel\\.app$'],
    handshakeTimeoutMs: Number(current.handshakeTimeoutMs) > 0 ? Number(current.handshakeTimeoutMs) : 15000,
    requestTimeoutMs: Number(current.requestTimeoutMs) > 0 ? Number(current.requestTimeoutMs) : 15000
  };
})();
