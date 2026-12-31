/** Installation identity; callers persist the result with the SAM. */
export function createMachineSid(cryptoProvider: Crypto = globalThis.crypto): string {
  return 'S-1-5-21-' + cryptoProvider.getRandomValues(new Uint32Array(3)).join('-');
}
