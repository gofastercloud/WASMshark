import './styles.css';
import { createIntakeView } from './intake/intakeView.ts';
import { createWasmWorkerClient, type WasmWorkerClient } from './worker/client.ts';

export interface AppShell {
  readonly client: WasmWorkerClient;
  dispose(): void;
}

/** Mounts the WASMshark capture intake shell and initializes the off-thread worker bridge. */
export function mountApp(root: HTMLElement): AppShell {
  const shell = document.createElement('main');
  shell.className = 'app-shell';

  const header = document.createElement('header');
  header.className = 'app-header';

  const heading = document.createElement('h1');
  heading.className = 'app-title';
  heading.textContent = 'WASMshark';

  const subtitle = document.createElement('p');
  subtitle.className = 'app-subtitle';
  subtitle.textContent =
    'Offline packet capture inspector — 100% client-side WASM.';

  header.append(heading, subtitle);

  const intakeHost = document.createElement('div');
  shell.append(header, intakeHost);
  root.replaceChildren(shell);

  const client = createWasmWorkerClient();
  const intake = createIntakeView(intakeHost, { client });

  return {
    client,
    dispose: () => {
      intake.dispose();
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
