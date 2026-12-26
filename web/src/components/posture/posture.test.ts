import { describe, expect, it, vi } from 'vitest';
import { AsnResolver } from '../../asn/index.ts';
import { parseFilter } from '../../filter/index.ts';
import { createMockDoc, MockElement } from '../mockDom.ts';
import {
  buildJa4FilterExpr,
  CLASSICAL_EXPOSED_FILTER,
  computePostureSummary,
  createAsnImportControl,
  createPqcPostureBar,
  PQC_PROTECTED_FILTER,
  type PostureSessionRecord,
} from './index.ts';

describe('PqcPostureBar', () => {
  it('aggregates unique sessions and ranks top JA4 fingerprints deterministically', () => {
    const sessions: PostureSessionRecord[] = [
      { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d_pqc_a' },
      { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d_pqc_a' },
      { sessionId: 's2', tlsPosture: 'hybrid', ja4: 't13d_hyb_b' },
      { sessionId: 's3', tlsPosture: 'classical', ja4: 't13d_cls_c' },
      { sessionId: 's4', tlsPosture: 'legacy', ja4: 't13d_cls_c' },
    ];

    const summary = computePostureSummary(sessions, 2);
    expect(summary.totalSessions).toBe(4);
    expect(summary.pqcProtectedCount).toBe(2);
    expect(summary.classicalExposedCount).toBe(2);
    expect(summary.pqcProtectedPct).toBe(50);
    expect(summary.classicalExposedPct).toBe(50);
    expect(summary.topJa4).toEqual([
      { ja4: 't13d_cls_c', count: 2 },
      { ja4: 't13d_hyb_b', count: 1 },
    ]);
  });

  it('emits valid display-filter expressions when posture badges or JA4 chips are clicked', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const emitted: string[] = [];

    const bar = createPqcPostureBar(container as unknown as HTMLElement, {
      doc,
      sessions: [
        { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d1516h2_8daaf615' },
        { sessionId: 's2', tlsPosture: 'classical', ja4: 't13d1516h2_deadbeef' },
      ],
      onFilterSelect: (expr) => emitted.push(expr),
    });

    const root = bar.root as unknown as MockElement;
    const pqcBtn = root.findAll((el) => el.classList.contains('posture-badge--pqc'))[0]!;
    const exposedBtn = root.findAll((el) =>
      el.classList.contains('posture-badge--exposed'),
    )[0]!;
    const ja4Chips = root.findAll((el) =>
      el.classList.contains('posture-ja4-chip'),
    );

    expect(exposedBtn.classList.contains('posture-badge--alert')).toBe(true);
    expect(ja4Chips).toHaveLength(2);

    pqcBtn.click();
    exposedBtn.click();
    ja4Chips[0]!.click();

    expect(emitted).toEqual([
      PQC_PROTECTED_FILTER,
      CLASSICAL_EXPOSED_FILTER,
      buildJa4FilterExpr('t13d1516h2_8daaf615'),
    ]);

    for (const expr of emitted) {
      const parsed = parseFilter(expr);
      expect(parsed.diagnostics).toEqual([]);
      expect(parsed.ast).not.toBeNull();
    }

    bar.setSessions([{ sessionId: 's1', tlsPosture: 'pqc' }]);
    expect(exposedBtn.classList.contains('posture-badge--alert')).toBe(false);

    bar.dispose();
  });
});

describe('AsnImportControl', () => {
  it('imports local CSV/TSV ASN tables strictly in memory and resets to default', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const resolver = new AsnResolver();
    const baselineSize = resolver.size;
    const onChange = vi.fn();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    const control = createAsnImportControl(container as unknown as HTMLElement, {
      resolver,
      doc,
      onChange,
    });

    expect(control.getState().isCustom).toBe(false);
    expect(control.getState().activePrefixCount).toBe(baselineSize);

    const csv = [
      'cidr,asn,org,class',
      '203.0.113.0/24,AS64512,Example Lab Net,PUBLIC',
      '198.51.100.0/24,AS64513,Test Peer,PUBLIC',
    ].join('\n');

    const fakeFile = {
      name: 'custom-asn.csv',
      text: async () => csv,
    } as unknown as File;

    await control.importFile(fakeFile);

    expect(control.getState().isCustom).toBe(true);
    expect(control.getState().sourceName).toBe('custom-asn.csv');
    expect(control.getState().importedCount).toBe(2);
    expect(resolver.lookup('203.0.113.42')?.asn).toBe('AS64512');
    expect(onChange).toHaveBeenCalledTimes(1);

    const root = control.root as unknown as MockElement;
    const resetBtn = root.findAll((el) =>
      el.classList.contains('asn-reset-button'),
    )[0]!;
    expect(resetBtn.disabled).toBe(false);

    resetBtn.click();
    expect(control.getState().isCustom).toBe(false);
    expect(control.getState().activePrefixCount).toBe(baselineSize);
    expect(resolver.lookup('203.0.113.42')?.asn).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();

    fetchSpy.mockRestore();
    control.dispose();
  });

  it('does not mutate shared AsnResolver when disposed while importFile is in flight or afterwards', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const resolver = new AsnResolver();
    resolver.importTable('203.0.113.0/24,AS64512,Active Net,PUBLIC\n');
    const expectedSize = resolver.size;
    const onChange = vi.fn();

    const control = createAsnImportControl(container as unknown as HTMLElement, {
      resolver,
      doc,
      onChange,
    });

    let resolveText!: (text: string) => void;
    const pendingFile = {
      name: 'late.csv',
      text: () =>
        new Promise<string>((resolve) => {
          resolveText = resolve;
        }),
    } as unknown as File;

    const importPromise = control.importFile(pendingFile);
    control.dispose();
    resolveText('198.51.100.0/24,AS64599,Late Net,PUBLIC\n');
    const result = await importPromise;

    expect(result.importedCount).toBe(0);
    expect(resolver.size).toBe(expectedSize);
    expect(resolver.lookup('203.0.113.5')?.asn).toBe('AS64512');
    expect(resolver.lookup('198.51.100.5')?.asn).toBeNull();
    expect(onChange).not.toHaveBeenCalled();

    control.importText('198.51.100.0/24,AS64599,After Dispose,PUBLIC\n');
    expect(resolver.size).toBe(expectedSize);
    expect(resolver.lookup('198.51.100.5')?.asn).toBeNull();

    control.reset();
    expect(resolver.size).toBe(expectedSize);
    expect(resolver.lookup('203.0.113.5')?.asn).toBe('AS64512');
  });
});
