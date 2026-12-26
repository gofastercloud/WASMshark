import { createWasmWorkerClient, type WasmWorkerClient } from './worker/client.ts';

export interface AppShell {
  readonly client: WasmWorkerClient;
  dispose(): void;
}

/** Mounts the minimal WASMshark shell and initializes the off-thread worker bridge. */
export function mountApp(root: HTMLElement): AppShell {
  const heading = document.createElement('h1');
  heading.textContent = 'WASMshark';

  const status = document.createElement('p');
  status.textContent = 'Offline packet capture inspector ready.';

  root.replaceChildren(heading, status);

  const client = createWasmWorkerClient();
  return {
    client,
    dispose: () => client.terminate(),
  };
}

if (typeof document !== 'undefined') {
  const root = document.getElementById('app');
  if (root) {
    mountApp(root);
  }
}
