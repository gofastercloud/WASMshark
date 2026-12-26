import './styles.css';
import { createApp, type AppHandle } from './App.ts';
import { createWasmWorkerClient, type WasmWorkerClient } from './worker/client.ts';

export interface AppShell {
  readonly client: WasmWorkerClient;
  readonly app: AppHandle;
  dispose(): void;
}

/** Mounts the WASMshark dark-room inspector workspace and off-thread worker bridge. */
export function mountApp(root: HTMLElement): AppShell {
  const client = createWasmWorkerClient();
  const app = createApp(root, { client });

  return {
    client,
    app,
    dispose: () => {
      app.dispose();
      client.terminate();
    },
  };
}

if (typeof document !== 'undefined') {
  const root = document.getElementById('app');
  if (root) {
    mountApp(root);
  }
}
