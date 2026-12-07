import { readValidatedBody, setHeader } from 'h3';
import z from 'zod';

import Database from '#server/utils/Database';
import WireGuard from '#server/utils/WireGuard';
import { definePermissionEventHandler } from '#server/utils/handler';
import { routingMutationHttpError } from '#server/utils/routingMutationRequest';
import { validateZod } from '#server/utils/types';
import { regionalCountries } from '#shared/utils/regionalCountries';

const country = z.enum(regionalCountries);
const actionSchema = z.union([
  z.strictObject({ action: z.enum(['refresh', 'pause', 'resume']), country }),
  z.strictObject({
    action: z.enum(['approve', 'rollback', 'review']),
    country,
    digest: z.string().regex(/^[a-f0-9]{64}$/),
  }),
]);
export default definePermissionEventHandler(
  'admin',
  'any',
  async ({ event }) => {
    setHeader(event, 'Cache-Control', 'no-store');
    const request = await readValidatedBody(
      event,
      validateZod(actionSchema, event)
    );
    try {
      if (request.action === 'refresh')
        return await Database.regionalRefresh.refresh(request.country);
      if (request.action === 'review')
        return await Database.regional.review(request.country, request.digest);
      if ('digest' in request) {
        const revision = await Database.regional.reapply(
          request.country,
          request.action,
          request.digest
        );
        const { runtime } = await WireGuard.requestReconcile(
          'regional-snapshot-reapply'
        );
        return { state: 'selected', revision, runtime };
      }
      await Database.regional.pause(
        request.country,
        request.action === 'pause'
      );
      return { state: request.action === 'pause' ? 'paused' : 'resumed' };
    } catch (error) {
      return routingMutationHttpError(event, error);
    }
  }
);
