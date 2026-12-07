// Hash the normal client export formats inside an isolated staging clone.
import { createHash } from 'node:crypto';
import { createNodeSqliteDatabase } from '../../src/server/database/nodeSqlite';
import * as schema from '../../src/server/database/schema';
import {
  ConfigFormatUnavailableError,
  wg,
} from '../../src/server/utils/wgHelper';

if (process.env.WG_EASY_CLONE_PROOF !== '1')
  throw new Error('A staging clone is required');
const store = createNodeSqliteDatabase('/etc/wireguard/wg-easy.db', schema);
const hash = (text: string) => createHash('sha256').update(text).digest('hex');
try {
  const clients = await store.db.query.client.findMany({
    orderBy: (client, { asc }) => [asc(client.id)],
  });
  const interfaces = await store.db.query.wgInterface.findMany();
  const defaults = await store.db.query.userConfig.findMany();
  const results = [];
  let available = 0;
  for (const client of clients) {
    const iface = interfaces.find((row) => row.name === client.interfaceId);
    const config = defaults.find((row) => row.id === client.interfaceId);
    if (!iface || !config) throw new Error('Client interface configuration missing');
    for (const format of ['auto', 'wireguard', 'amneziawg'] as const) {
      let digest;
      try {
        digest = hash(wg.generateClientConfig(iface, config, client, {
          enableIpv6: process.env.DISABLE_IPV6 !== 'true',
          format,
        }));
        available++;
      } catch (error) {
        if (!(error instanceof ConfigFormatUnavailableError) || format === 'auto') throw error;
        digest = 'unavailable';
      }
      results.push([client.id, format, digest]);
    }
  }
  if (!clients.length) throw new Error('Expected staging client profiles');
  console.log(JSON.stringify({ clients: clients.length, available, unavailable: results.length - available, digest: hash(JSON.stringify(results)) }));
} finally {
  await store.close();
}
