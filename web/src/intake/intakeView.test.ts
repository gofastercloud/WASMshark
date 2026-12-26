import { describe, expect, it, vi } from 'vitest';
import { createMockDoc, MockElement } from '../components/mockDom.ts';
import { SAMPLE_CAPTURES, type SampleCapture } from '../samples/index.ts';
import type { WasmWorkerClient } from '../worker/client.ts';
import { createIntakeView } from './intakeView.ts';

function findByClass(root: MockElement, cls: string): MockElement | undefined {
  return root.findAll((el) => el.classList.contains(cls))[0];
}

describe('intakeView hero stage and sample preview pills', () => {
  it('renders decorative radar-ring element and preserves drop-zone ARIA, keyboard, and drag-over semantics', () => {
    const doc = createMockDoc();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcap',
        packetCount: 0,
        truncated: false,
        packets: [],
      }),
    );

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const dropZone = findByClass(root, 'drop-zone')!;
    const radarRing = findByClass(dropZone, 'drop-zone-radar');
    const fileInput = findByClass(root, 'file-picker-input')!;
    const clickSpy = vi.spyOn(fileInput, 'click');

    expect(dropZone.getAttribute('role')).toBe('region');
    expect(dropZone.getAttribute('aria-label')).toBe('Packet capture drop zone');
    expect(dropZone.tabIndex).toBe(0);
    expect(radarRing).toBeDefined();
    expect(radarRing!.getAttribute('aria-hidden')).toBe('true');

    // Keyboard activation on Enter and Space triggers hidden file input
    dropZone.dispatchEvent({ type: 'keydown', key: 'Enter' });
    dropZone.dispatchEvent({ type: 'keydown', key: ' ' });
    expect(clickSpy).toHaveBeenCalledTimes(2);

    // Drag-over toggles active feedback class and drop clears it
    dropZone.dispatchEvent({ type: 'dragover' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(true);
    dropZone.dispatchEvent({ type: 'dragleave' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(false);
    dropZone.dispatchEvent({ type: 'dragenter' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(true);
    dropZone.dispatchEvent({ type: 'drop', dataTransfer: { files: [] } });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(false);

    view.dispose();
  });

  it('renders protocol and packet-count preview pills from SampleCapture metadata and preserves click handlers', async () => {
    const doc = createMockDoc();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcapng',
        packetCount: 36,
        truncated: false,
        packets: [],
      }),
    );

    const customSamples: readonly SampleCapture[] = [
      ...SAMPLE_CAPTURES,
      {
        id: 'single-packet-test',
        name: 'Single Packet',
        filename: 'single.pcap',
        format: 'pcap',
        description: 'One packet test fixture.',
        packetCount: 1,
        highlights: ['mTLS'],
        generate: () => SAMPLE_CAPTURES[0]!.generate(),
      },
    ];

    const view = createIntakeView(host, {
      doc,
      samples: customSamples,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const buttons = root.findAll((el) =>
      el.classList.contains('sample-button'),
    );
    expect(buttons).toHaveLength(customSamples.length);

    // Built-in showcase card includes format, packetCount, and extracted protocol highlight pills
    const showcaseBtn = buttons.find(
      (btn) => btn.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
    )!;
    const showcasePills = showcaseBtn
      .findAll((el) => el.classList.contains('sample-pill'))
      .map((el) => el.textContent);
    expect(showcasePills).toContain('PCAPNG');
    expect(showcasePills).toContain('36 packets');
    expect(showcasePills).toContain('PQC');
    expect(showcasePills).toContain('QUIC');

    // Singular packet count and custom short highlight pill
    const singleBtn = buttons.find(
      (btn) => btn.getAttribute('data-sample-id') === 'single-packet-test',
    )!;
    const singlePills = singleBtn
      .findAll((el) => el.classList.contains('sample-pill'))
      .map((el) => el.textContent);
    expect(singlePills).toEqual(['PCAP', '1 packet', 'mTLS']);

    // Clicking sample button still loads the sample
    showcaseBtn.click();
    await vi.waitFor(() => {
      expect(view.getState().status).toBe('ready');
    });
    expect(view.getState().filename).toBe('multi-asn-pqc-showcase.pcapng');

    view.dispose();
  });
});
