import { defineNitroPlugin } from 'nitropack/runtime';

import Database from '#server/utils/Database';
import WireGuard from '#server/utils/WireGuard';
import { RELEASE } from '#server/utils/config';
import { close as closeDatabase } from '#db/sqlite';

export default defineNitroPlugin((nitroApp) => {
  console.log(`
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃   wg-easy - https://github.com/wg-easy/wg-easy   ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┫
┃ wg-easy:  ${RELEASE.padEnd(38)} ┃
┃ Node:     ${process.version.padEnd(38)} ┃
┃ Platform: ${process.platform.padEnd(38)} ┃
┃ Arch:     ${process.arch.padEnd(38)} ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
`);
  nitroApp.hooks.hook('close', async () => {
    console.log('Shutting down');
    await Database.regionalRefresh.stop();
    await WireGuard.Shutdown();
    await closeDatabase();
  });
});
