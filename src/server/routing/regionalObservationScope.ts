import { AsyncLocalStorage } from 'node:async_hooks';
import { fork } from 'node:child_process';
import { existsSync } from 'node:fs';

import {
  maxConcurrentObservations,
  maxObservationBytes,
  observationDeadlineMs,
  observationIndex,
  type ObservationReply,
} from './regionalObservationCatalog';

const workerPath = '/app/server/regional-observer.cjs';
const current = new AsyncLocalStorage<RegionalObserver>();

class RegionalObserver {
  private readonly child = fork(workerPath, [], {
    execArgv: [],
    env: { PATH: process.env.PATH, LANG: 'C' },
    stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    serialization: 'advanced',
  });
  private nextId = 0;
  private stopped = false;
  private readonly pending = new Map<
    number,
    {
      complete: (reply?: ObservationReply) => void;
    }
  >();

  constructor() {
    this.child.once('error', () => this.stop());
    this.child.once('disconnect', () => this.stop());
    this.child.once('exit', () => this.stop());
    this.child.on('message', (reply: ObservationReply) => {
      this.pending.get(reply.id)?.complete(reply);
    });
  }

  read(index: number, limit: number) {
    // Once the helper is gone, later recovery checks use the normal direct runner.
    if (this.stopped || this.pending.size >= maxConcurrentObservations) return;
    const id = ++this.nextId;
    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => this.stop(), observationDeadlineMs);
      const complete = (reply?: ObservationReply) => {
        clearTimeout(timer);
        this.pending.delete(id);
        if (
          typeof reply?.output === 'string' &&
          Buffer.byteLength(reply.output) <= limit
        )
          resolve(reply.output);
        else reject(new Error('Regional command observation failed'));
      };
      this.pending.set(id, { complete });
      this.child.send({ id, index, limit }, (error) => {
        if (error) this.stop();
      });
    });
  }

  stop() {
    if (this.stopped) return;
    this.stopped = true;
    if (this.child.connected) this.child.disconnect();
    for (const request of this.pending.values()) request.complete();
  }
}

export async function withRegionalObservations<T>(
  regional: boolean,
  fn: () => Promise<T>
) {
  if (
    !regional ||
    process.platform !== 'linux' ||
    current.getStore() ||
    !existsSync(workerPath)
  )
    return fn();
  const observer = new RegionalObserver();
  try {
    return await current.run(observer, fn);
  } finally {
    observer.stop();
  }
}

export function readRegionalObservation(
  command: string,
  args: readonly string[],
  limit = maxObservationBytes
) {
  const observer = current.getStore();
  if (
    !observer ||
    !Number.isSafeInteger(limit) ||
    limit <= 0 ||
    limit > maxObservationBytes
  )
    return;
  const index = observationIndex(command, args);
  if (index !== undefined) return observer.read(index, limit);
}
