import type { ServerHubSSHAPI } from '../types/wasm';

let loadPromise: Promise<ServerHubSSHAPI> | null = null;

/**
 * Loads and initializes the Go WASM SSH engine once per tab.
 * Uses WebAssembly.instantiateStreaming with an arrayBuffer fallback.
 */
export function loadServerHubSSH(): Promise<ServerHubSSHAPI> {
  if (window.ServerHubSSH) {
    return Promise.resolve(window.ServerHubSSH);
  }
  if (loadPromise) {
    return loadPromise;
  }

  loadPromise = (async () => {
    if (typeof window.Go !== 'function') {
      throw new Error('Go WASM runtime (wasm_exec.js) failed to load.');
    }

    const ready = new Promise<ServerHubSSHAPI>((resolve, reject) => {
      const timeout = window.setTimeout(() => {
        delete window.__onServerHubSSHReady;
        reject(new Error('Timed out waiting for ServerHubSSH WASM module initialization.'));
      }, 15_000);

      window.__onServerHubSSHReady = (api) => {
        window.clearTimeout(timeout);
        delete window.__onServerHubSSHReady;
        resolve(api);
      };
    });

    const go = new window.Go();
    let result: WebAssembly.WebAssemblyInstantiatedSource;

    if (typeof WebAssembly.instantiateStreaming === 'function') {
      try {
        result = await WebAssembly.instantiateStreaming(
          fetch('/ssh.wasm', { cache: 'no-cache' }),
          go.importObject,
        );
      } catch {
        const res = await fetch('/ssh.wasm', { cache: 'no-cache' });
        if (!res.ok) {
          throw new Error(`Failed to fetch /ssh.wasm (HTTP ${res.status})`);
        }
        const bytes = await res.arrayBuffer();
        result = await WebAssembly.instantiate(bytes, go.importObject);
      }
    } else {
      const res = await fetch('/ssh.wasm', { cache: 'no-cache' });
      if (!res.ok) {
        throw new Error(`Failed to fetch /ssh.wasm (HTTP ${res.status})`);
      }
      const bytes = await res.arrayBuffer();
      result = await WebAssembly.instantiate(bytes, go.importObject);
    }

    // go.run resolves only when main() exits; keep it running in the background.
    void go.run(result.instance).catch((err) => {
      console.error('WASM runtime exited unexpectedly:', err);
    });

    return ready;
  })().catch((err) => {
    loadPromise = null;
    throw err;
  });

  return loadPromise;
}
