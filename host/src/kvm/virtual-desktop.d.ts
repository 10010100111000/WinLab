declare module 'virtual:winlab-desktop' {
  export const styleText: string;
  export function initialize(scope: {
    window: object;
    document: Document;
    setTimeout: Window['setTimeout'];
    clearTimeout: Window['clearTimeout'];
    setInterval: Window['setInterval'];
    clearInterval: Window['clearInterval'];
  }): Generator<void, void, unknown>;
}
