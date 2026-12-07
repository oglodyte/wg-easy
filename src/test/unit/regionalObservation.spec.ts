import { EventEmitter } from 'node:events';

import { afterEach, expect, test, vi } from 'vitest';

import {
  observationIndex,
  type ObservationRequest,
} from '#server/routing/regionalObservationCatalog';
import {
  readRegionalObservation,
  withRegionalObservations,
} from '#server/routing/regionalObservationScope';

const { fork, exists } = vi.hoisted(() => ({ fork: vi.fn(), exists: vi.fn() }));
vi.mock('node:child_process', async (load) => ({
  ...(await load<typeof import('node:child_process')>()),
  fork,
}));
vi.mock('node:fs', async (load) => ({
  ...(await load<typeof import('node:fs')>()),
  existsSync: exists,
}));
afterEach(() => {
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

function fixture() {
  vi.spyOn(process, 'platform', 'get').mockReturnValue('linux');
  const child = Object.assign(new EventEmitter(), {
    connected: true,
    send: vi.fn(),
    disconnect: vi.fn(),
  });
  exists.mockReturnValue(true);
  fork.mockReturnValue(child);
  return child;
}

test('accepts only exact read-only argument vectors and excludes device credentials', () => {
  expect(observationIndex('nft', ['-j', 'list', 'tables', 'ip'])).toEqual(
    expect.any(Number)
  );
  expect(observationIndex('nft', ['-f', '-'])).toBeUndefined();
  expect(observationIndex('awg', ['show', 'all', 'dump'])).toBeUndefined();
  expect(
    observationIndex('ip', ['-j', '-4', 'rule', 'show', ''])
  ).toBeUndefined();
});

test('matches fresh concurrent replies to their requests and releases the worker after the transition', async () => {
  const child = fixture();
  await withRegionalObservations(false, async () => {
    expect(readRegionalObservation('ip', ['-Version'])).toBeUndefined();
  });
  expect(fork).not.toHaveBeenCalled();
  await withRegionalObservations(true, async () => {
    const a = readRegionalObservation('ip', ['-Version'], 64);
    const b = readRegionalObservation('ip', ['-Version'], 64);
    const requests = child.send.mock.calls.map(
      ([r]) => r as ObservationRequest
    );
    expect(requests).toHaveLength(2);
    expect(requests[0]!.id).not.toEqual(requests[1]!.id);
    child.emit('message', { id: requests[1]!.id, output: 'second' });
    child.emit('message', { id: requests[0]!.id, output: 'first' });
    expect(await Promise.all([a, b])).toEqual(['first', 'second']);
  });
  expect(child.disconnect).toHaveBeenCalledOnce();
  expect(readRegionalObservation('ip', ['-Version'])).toBeUndefined();
});

test('rejects every interrupted read and allows fresh direct observations for recovery', async () => {
  const child = fixture();
  await withRegionalObservations(true, async () => {
    const reads = Promise.allSettled([
      readRegionalObservation('ip', ['-Version']),
      readRegionalObservation('iptables', ['--version']),
    ]);
    child.connected = false;
    child.emit('disconnect');
    expect((await reads).map((r) => r.status)).toEqual([
      'rejected',
      'rejected',
    ]);
    expect(readRegionalObservation('ip', ['-Version'])).toBeUndefined();
  });
});
