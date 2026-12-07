import { setTimeout as wait } from 'node:timers/promises';

import type { RegionalStore } from '../database/repositories/regional/service';
import type { RegionalCountry } from '../../shared/utils/regionalCountries';

import { fetchRegionalFeed } from './regionalFeed';

export class RegionalRefreshQueue {
  private tail: Promise<void> = Promise.resolve();
  private readonly active = new Map<
    RegionalCountry,
    { scheduled: boolean; result: ReturnType<RegionalRefreshQueue['run']> }
  >();
  private timer?: ReturnType<typeof setTimeout>;
  private stopped = false;

  constructor(
    private readonly store: RegionalStore,
    private readonly reconcile: () => Promise<unknown>,
    private readonly fetchFeed = fetchRegionalFeed,
    private readonly clock = Date.now
  ) {}

  private async run(country: RegionalCountry, scheduled: boolean) {
    if (this.stopped) return { state: 'stopped' as const };
    let claim = await this.store.claim(country, scheduled, this.clock());
    if (claim.state === 'spacing' && claim.waitMs <= 1000) {
      await wait(claim.waitMs);
      claim = await this.store.claim(country, scheduled, this.clock());
    }
    if (claim.state !== 'claimed') return { state: claim.state };
    let result;
    let digest: string | null = null;
    try {
      const download = await this.fetchFeed(country, {
        etag: claim.etag,
        lastModified: claim.lastModified,
      });
      if (!download.unchanged) digest = download.snapshot.digest;
      result = await this.store.receive(claim.lease, download, this.clock());
    } catch (error) {
      return this.store.fail(claim.lease, error, this.clock(), digest);
    }
    if (result.state === 'selected') await this.reconcile();
    return result;
  }

  refresh(
    country: RegionalCountry,
    scheduled = false
  ): ReturnType<RegionalRefreshQueue['run']> {
    if (this.stopped) return Promise.resolve({ state: 'stopped' });
    const existing = this.active.get(country);
    if (existing) {
      if (!scheduled && existing.scheduled)
        return existing.result.then((r) =>
          r.state === 'not_due' ? this.refresh(country) : r
        );
      return existing.result;
    }
    const result = this.tail
      .then(() => this.run(country, scheduled))
      .finally(() => this.active.delete(country));
    this.tail = result.then(
      () => {},
      () => {}
    );
    this.active.set(country, { scheduled, result });
    return result;
  }

  start() {
    if (this.timer || this.stopped) return;
    const tick = async () => {
      try {
        for (const country of await this.store.referencedCountries()) {
          if (this.stopped) break;
          await this.refresh(country, true);
        }
      } catch {
        console.error(
          'Regional refresh scheduler could not complete its database check'
        );
      } finally {
        if (!this.stopped) this.timer = setTimeout(tick, 60_000).unref();
      }
    };
    this.timer = setTimeout(tick, 1000).unref();
  }
  async stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    await this.tail;
  }
}
