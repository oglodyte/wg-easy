import { execFile } from '../server/utils/cmd';
import {
  maxConcurrentObservations,
  maxObservationBytes,
  observationCommands,
  observationDeadlineMs,
  type ObservationRequest,
  type ObservationReply,
} from '../server/routing/regionalObservationCatalog';

const active = new Map<number, AbortController>();
process.once('disconnect', () => {
  for (const controller of active.values()) controller.abort();
});

process.on('message', async (request: ObservationRequest) => {
  if (
    !request ||
    !Number.isSafeInteger(request.id) ||
    request.id < 1 ||
    active.has(request.id) ||
    !Number.isInteger(request.index) ||
    !observationCommands[request.index] ||
    !Number.isSafeInteger(request.limit) ||
    request.limit < 1 ||
    request.limit > maxObservationBytes ||
    active.size >= maxConcurrentObservations
  ) {
    process.disconnect();
    return;
  }
  const [command, ...args] = observationCommands[request.index]!;
  const controller = new AbortController();
  active.set(request.id, controller);
  const reply: ObservationReply = { id: request.id };
  try {
    reply.output = await execFile(command!, args, {
      log: false,
      maxOutputBytes: request.limit,
      signal: AbortSignal.any([
        controller.signal,
        AbortSignal.timeout(observationDeadlineMs),
      ]),
    });
  } catch {
    // Send no partial output. The coordinator retains its normal failure and recovery path.
  } finally {
    active.delete(request.id);
  }
  if (process.connected) process.send!(reply, () => {});
});
