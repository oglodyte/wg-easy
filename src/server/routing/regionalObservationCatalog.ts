// Both processes use this fixed catalog. IPC carries only the index and byte limit.
const observer = '/usr/local/bin/wg-easy-regional-observe';
export const observationCommands = [
  [observer, 'nft-generation'],
  [observer, 'routes', '51999', '52001', '52999'],
  ['nft', '-j', 'list', 'tables', 'ip'],
  ['nft', '-t', '-s', '-j', 'list', 'ruleset'],
  ['ip', '-Version'],
  ['iptables', '--version'],
  ['iptables-restore', '--version'],
  ...['-4', '-6'].map((family) => ['ip', '-j', family, 'rule', 'show']),
  ...['wg_easy_regions', 'wg_easy_region_guard'].flatMap((table) =>
    [[], ['-t']].map((options) => [
      'nft',
      ...options,
      '-s',
      '-j',
      'list',
      'table',
      'ip',
      table,
    ])
  ),
  ...['iptables-save', 'ip6tables-save'].flatMap((tool) =>
    ['filter', 'raw', 'mangle', 'nat'].map((table) => [tool, '-t', table])
  ),
];
export const maxObservationBytes = 16 * 1024 * 1024;
export const maxConcurrentObservations = 16;
export const observationDeadlineMs = 15_000;
const indices = new Map(
  observationCommands.map((args, i) => [JSON.stringify(args), i])
);
export function observationIndex(command: string, args: readonly string[]) {
  return indices.get(JSON.stringify([command, ...args]));
}
export type ObservationRequest = { id: number; index: number; limit: number };
export type ObservationReply = { id: number; output?: string };
