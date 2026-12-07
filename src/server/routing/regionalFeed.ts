import {
  normalizeRegionalSnapshot,
  REGIONAL_LIMITS,
} from '../utils/regionalSnapshots';
import {
  regionalCountries,
  type RegionalCountry,
} from '../../shared/utils/regionalCountries';

import { PolicyValidationError } from './policyValidationError';

export type NormalizedRegion = ReturnType<typeof normalizeRegionalSnapshot>;
export const feedDayMs = 86_400_000;

export async function fetchRegionalFeed(
  country: RegionalCountry,
  validators: { etag: string | null; lastModified: string | null },
  request: typeof fetch = fetch
) {
  if (!regionalCountries.includes(country))
    throw new PolicyValidationError('invalid_regional_country');
  const headers = new Headers();
  if (validators.etag) headers.set('If-None-Match', validators.etag);
  if (validators.lastModified)
    headers.set('If-Modified-Since', validators.lastModified);
  const result = await request(
    'https://www.ipdeny.com/ipblocks/data/aggregated/' +
      country.toLowerCase() +
      '-aggregated.zone',
    {
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    }
  );
  if (result.status === 304 && (validators.etag || validators.lastModified))
    return { unchanged: true as const };
  if (result.status !== 200 || !result.body) {
    await result.body?.cancel();
    throw new PolicyValidationError('regional_provider_unavailable');
  }
  const reader = result.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > REGIONAL_LIMITS.bytes)
        throw new PolicyValidationError('regional_feed_too_large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const source = new TextDecoder('utf-8', { fatal: true }).decode(
    Buffer.concat(chunks, bytes)
  );
  const prefixes = source.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
  const snapshot = normalizeRegionalSnapshot(country, prefixes);
  const validator = (key: string) => {
    const value = result.headers.get(key);
    return value && value.length <= 512 && /^[\x20-\x7e]+$/.test(value)
      ? value
      : null;
  };
  return {
    unchanged: false as const,
    snapshot,
    etag: validator('etag'),
    lastModified: validator('last-modified'),
  };
}

export function regionalDifference(
  previous: NormalizedRegion,
  next: NormalizedRegion
) {
  const before = new Set(previous.prefixes),
    after = new Set(next.prefixes);
  // Original entries retain nesting. Merge only for counting covered addresses.
  function intervals(snapshot: NormalizedRegion) {
    const merged: { start: number; end: number }[] = [];
    for (const { start, end } of snapshot.entries) {
      const last = merged.at(-1);
      if (last && start <= last.end) last.end = Math.max(last.end, end);
      else merged.push({ start, end });
    }
    return merged;
  }
  const a = intervals(previous),
    b = intervals(next);
  let i = 0,
    j = 0,
    intersection = 0;
  while (i < a.length && j < b.length) {
    const x = a[i]!,
      y = b[j]!;
    intersection += Math.max(
      0,
      Math.min(x.end, y.end) - Math.max(x.start, y.start)
    );
    if (x.end <= y.end) i++;
    if (y.end <= x.end) j++;
  }
  return {
    addedEntries: next.prefixes.filter((p) => !before.has(p)).length,
    removedEntries: previous.prefixes.filter((p) => !after.has(p)).length,
    addedAddresses: next.addresses - intersection,
    removedAddresses: previous.addresses - intersection,
  };
}
