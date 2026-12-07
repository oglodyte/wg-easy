import { RegionalControlUnavailableError } from '#server/utils/nativeRouting';
import type {
  PolicyPublicationTransaction,
  RoutingPolicyRuntimeService,
} from '#db/repositories/runtime/policyService';
import type { RoutingExecutor } from '#server/utils/routingExecutor';
import {
  buildRoutingGuard,
  type RoutingGuard,
  type RoutingGuardPlan,
  type RoutingGuardScope,
} from '#server/utils/routingGuard';
import type { RoutingPolicyBackups } from '#server/utils/routingPolicyBackups';
import type { ManagedLifecycleIntent } from '#server/utils/managedLifecycleIntent';
import {
  parseRoutingPolicyJournal,
  parsePolicyBootstrapBaseline,
  RoutingPolicyJournalError,
} from '#server/utils/routingPolicyJournal';
import { renderRoutingPolicyLinux } from '#server/utils/routingPolicyLinux';
import { buildRoutingPlan } from '#server/utils/routing';
import { routingPolicyRuntimeFingerprint } from '#server/utils/routingPolicyRuntime';
import { assertRoutingAvailabilityWithdrawal } from '#server/utils/routingPolicyAvailability';
import { buildRoutingPolicyTransition } from '#server/utils/routingPolicyTransition';
import type {
  AppliedRoutingPolicyPlan,
  PendingPolicyTransition,
  RoutingPolicyJournal,
  PolicyBootstrapBaseline,
} from '#shared/types/routingPolicy';

/** Called inside the existing serialized coordinator, never a second loop. */
export type PolicyRecoveryDependencies = {
  journal: RoutingPolicyRuntimeService;
  backups: RoutingPolicyBackups;
  executor: RoutingExecutor;
  guard: RoutingGuard;
  protectedPaths: readonly RoutingGuardScope[];
  candidateConfigurations?: ReadonlyMap<string, string | null>;
  previousConfigurations?: ReadonlyMap<string, string | null>;
  lifecycleIntent?: ManagedLifecycleIntent;
  beforeRestoreManagedState?: (
    previous: AppliedRoutingPolicyPlan,
    target: AppliedRoutingPolicyPlan,
    backup: string,
    guard: RoutingGuardPlan
  ) => Promise<void>;
  preflightManagedState: (
    previous: AppliedRoutingPolicyPlan,
    target: AppliedRoutingPolicyPlan
  ) => Promise<void>;
  applyManagedState: (
    target: AppliedRoutingPolicyPlan,
    guard: RoutingGuardPlan
  ) => Promise<void>;
  restoreManagedState: (
    previous: AppliedRoutingPolicyPlan,
    backup: string,
    guard: RoutingGuardPlan
  ) => Promise<void>;
  completeWithdrawalManagedState?: (
    previous: AppliedRoutingPolicyPlan,
    pending: PendingPolicyTransition,
    guard: RoutingGuardPlan
  ) => Promise<void>;
  verifyManagedState: (
    plan: AppliedRoutingPolicyPlan,
    guard: RoutingGuardPlan | null,
    configuration: 'previous' | 'target'
  ) => Promise<void>;
  validateConfig: (interfaceId: string, temporaryPath: string) => Promise<void>;
  publishGroups: (
    tx: PolicyPublicationTransaction,
    record: RoutingPolicyJournal,
    restored: boolean
  ) => Promise<void>;
};
export type PolicyTransitionResult =
  | {
      status: 'applied' | 'restored';
      cleanupPending: boolean;
    }
  | { status: 'failed'; guarded: boolean; errorCode: string };

// A missing classifier has closed the regional winners through the independent
// fallback. Reopening those paths requires their complete directional closure.
function regionalRepairGuard(
  plan: AppliedRoutingPolicyPlan,
  protectedPaths: readonly RoutingGuardScope[]
) {
  if (!plan.regionalVersions)
    throw new RoutingPolicyJournalError('regional_repair_baseline_missing');
  const regional = new Set(
    plan.groups.filter((g) => g.regional).map((g) => g.id)
  );
  const fallback = {
    ...plan,
    programs: plan.programs.map((p) => ({
      ...p,
      branches: p.branches.filter((b) => !regional.has(b.groupId)),
    })),
  };
  return buildRoutingPolicyTransition(fallback, plan, { protectedPaths });
}

async function ensureGuard(
  deps: PolicyRecoveryDependencies,
  guard: RoutingGuardPlan,
  superseded: RoutingGuardPlan | null = null
) {
  if (superseded) {
    await deps.guard.ensure(guard, superseded);
    return;
  }
  try {
    await deps.guard.verify(guard);
    return;
  } catch {
    /* Inspect absence before installing; unknown state stays untouched. */
  }
  await deps.guard.ensure(guard, superseded);
}
async function cleanup(
  deps: PolicyRecoveryDependencies,
  pending: PendingPolicyTransition
) {
  try {
    await deps.backups.remove(pending.backupBasenames[0]!);
    return false;
  } catch {
    return true;
  } // Only a private unreferenced orphan remains; no rollback after publication.
}
function safeFailure(error: unknown) {
  return error instanceof RoutingPolicyJournalError
    ? error.code
    : 'transition_failed';
}

// This bridge view is never stored as version 2 Applied evidence. The group,
// filter and interface semantics are unchanged; v1 owns the original prefixes.
export function bootstrapPrevious(
  target: RoutingPolicyJournal,
  baseline: PolicyBootstrapBaseline
): RoutingPolicyJournal {
  const plan = { ...target.plan, peers: baseline.peers };
  return {
    revision: target.revision,
    plan,
    fingerprint: routingPolicyRuntimeFingerprint(plan),
  };
}

/** Recover persisted uncertainty before starting another desired generation. */
export async function restorePendingRoutingPolicy(
  deps: PolicyRecoveryDependencies
): Promise<PolicyTransitionResult> {
  const state = await deps.journal.get();
  if (!state.pending) throw new RoutingPolicyJournalError('transition_missing');
  if (!state.applied && !state.pending.bootstrap)
    throw new RoutingPolicyJournalError('bootstrap_recovery_unavailable');
  const pending = state.pending,
    previous = state.applied ?? bootstrapPrevious(pending, pending.bootstrap!);
  const previousLinux = pending.bootstrap
      ? buildRoutingPlan(pending.bootstrap)
      : renderRoutingPolicyLinux(previous.plan),
    targetLinux = renderRoutingPolicyLinux(pending.plan);
  // Use the persisted closure, not a reduced closure recomputed after a crash.
  const guard = buildRoutingGuard(pending.guardScopes, {
    protectedPaths: deps.protectedPaths,
  });
  if (pending.repairMissingClassifier) {
    const closure = new Set(guard.scopes.map((s) => JSON.stringify(s)));
    if (
      regionalRepairGuard(previous.plan, deps.protectedPaths).scopes.some(
        (s) => !closure.has(JSON.stringify(s))
      )
    )
      throw new RoutingPolicyJournalError('regional_repair_guard_incomplete');
  }
  if (pending.withdrawal)
    return completePendingWithdrawal(deps, pending, previous, guard);
  try {
    await ensureGuard(deps, guard);
    await deps.journal.markRestoring(
      pending,
      pending.errorCode ?? 'interrupted_transition'
    );
    await deps.beforeRestoreManagedState?.(
      previous.plan,
      pending.plan,
      pending.backupBasenames[0]!,
      guard
    );
    await deps.guard.verify(guard);
    // This restoration uses private prior bytes even if desired rows/keys are gone.
    await deps.backups.restore(
      pending.backupBasenames[0]!,
      deps.validateConfig
    );
    await deps.guard.verify(guard);
    await deps.restoreManagedState(
      previous.plan,
      pending.backupBasenames[0]!,
      guard
    );
    await deps.guard.verify(guard);
    await deps.executor.apply(previousLinux, {
      previousPlan: targetLinux,
      guardedTransition: {
        guard,
        knownPlans: [targetLinux],
        repairMissingClassifier: pending.repairMissingClassifier,
      },
    });
    await deps.verifyManagedState(previous.plan, guard, 'previous');
    await deps.executor.verify(previousLinux, guard);
    await deps.journal.finishRestored(pending, async (tx) => {
      await deps.guard.remove(guard);
      await deps.executor.verify(previousLinux, null);
      await deps.verifyManagedState(previous.plan, null, 'previous');
      await deps.publishGroups(tx, previous, true);
    });
  } catch (error) {
    let guarded: boolean;
    try {
      await ensureGuard(deps, guard);
      guarded = true;
    } catch {
      guarded = false;
    }
    const errorCode = safeFailure(error);
    await deps.journal.markRestoring(pending, errorCode).catch(() => {});
    return { status: 'failed', guarded, errorCode };
  }
  return { status: 'restored', cleanupPending: await cleanup(deps, pending) };
}

/** A safety withdrawal always finishes down; old up-state is not recoverable. */
async function completePendingWithdrawal(
  deps: PolicyRecoveryDependencies,
  pending: PendingPolicyTransition,
  previous: RoutingPolicyJournal,
  guard: RoutingGuardPlan
): Promise<PolicyTransitionResult> {
  assertRoutingAvailabilityWithdrawal(previous, pending);
  const targetLinux = renderRoutingPolicyLinux(pending.plan),
    previousLinux = renderRoutingPolicyLinux(previous.plan),
    superseded = pending.supersededGuardScopes
      ? buildRoutingGuard(pending.supersededGuardScopes, {
          protectedPaths: deps.protectedPaths,
        })
      : null;
  try {
    await ensureGuard(deps, guard, superseded);
    await deps.journal.resumeWithdrawal(pending);
    // The private intent is bound to the down-device baseline on both sides.
    // It may retain completed old hook effects without recreating the device.
    if (deps.completeWithdrawalManagedState) {
      await deps.completeWithdrawalManagedState(previous.plan, pending, guard);
    } else {
      if (pending.withdrawal?.stopInterfaceIds?.length)
        throw new RoutingPolicyJournalError(
          'withdrawal_completion_unavailable'
        );
      await deps.beforeRestoreManagedState?.(
        pending.plan,
        pending.plan,
        pending.backupBasenames[0]!,
        guard
      );
      await deps.guard.verify(guard);
      await deps.backups.restore(
        pending.backupBasenames[0]!,
        deps.validateConfig
      );
      await deps.guard.verify(guard);
      await deps.restoreManagedState(
        pending.plan,
        pending.backupBasenames[0]!,
        guard
      );
    }
    await deps.verifyManagedState(pending.plan, guard, 'target');
    await deps.journal.advance(pending, 'guarded', 'peers');
    await deps.executor.apply(targetLinux, {
      previousPlan: pending.withdrawal?.resetNamespace
        ? undefined
        : previousLinux,
      guardedTransition: {
        guard,
        knownPlans: pending.withdrawal?.resetNamespace ? [] : [previousLinux],
        repairMissingClassifier: pending.repairMissingClassifier,
      },
    });
    await deps.journal.advance(pending, 'peers', 'classified');
    await deps.verifyManagedState(pending.plan, guard, 'target');
    await deps.executor.verify(targetLinux, guard);
    await deps.journal.advance(pending, 'classified', 'verified');
    await deps.journal.finishApplied(pending, async (tx) => {
      await deps.guard.remove(guard);
      await deps.executor.verify(targetLinux, null);
      await deps.verifyManagedState(pending.plan, null, 'target');
      await deps.publishGroups(tx, pending, false);
    });
  } catch (error) {
    let guarded = false;
    try {
      await ensureGuard(deps, guard, superseded);
      guarded = true;
    } catch {
      /* Unknown state remains untouched and Pending remains durable. */
    }
    const errorCode = safeFailure(error);
    await deps.journal.markRestoring(pending, errorCode).catch(() => {});
    return { status: 'failed', guarded, errorCode };
  }
  return { status: 'applied', cleanupPending: await cleanup(deps, pending) };
}

/** Inactive until all application activation prerequisites have passed. */
export async function applyGuardedRoutingPolicy(
  deps: PolicyRecoveryDependencies,
  value: RoutingPolicyJournal,
  {
    forcePeerIds = new Set<string>(),
    repairMissingClassifier = false,
    bootstrap,
    withdrawal,
  }: {
    forcePeerIds?: ReadonlySet<string>;
    repairMissingClassifier?: boolean;
    bootstrap?: PolicyBootstrapBaseline;
    withdrawal?: PendingPolicyTransition['withdrawal'];
  } = {}
): Promise<PolicyTransitionResult> {
  const target = parseRoutingPolicyJournal(value);
  const state = await deps.journal.get();
  if (state.pending) throw new RoutingPolicyJournalError('recovery_required');
  if (!state.applied && !bootstrap)
    throw new RoutingPolicyJournalError('bootstrap_recovery_unavailable');
  // Validate the bridge before backups, Linux preflight or any other mutation.
  const validatedBootstrap = bootstrap
    ? parsePolicyBootstrapBaseline(bootstrap, target)
    : undefined;
  if (validatedBootstrap && (state.version !== 1 || state.applied))
    throw new RoutingPolicyJournalError('version_unavailable');
  const previous =
    state.applied ?? bootstrapPrevious(target, validatedBootstrap!);
  if (withdrawal)
    assertRoutingAvailabilityWithdrawal(state.applied, {
      ...target,
      withdrawal,
      stage: 'prepared',
      guardScopes: [],
      backupBasenames: [],
      errorCode: null,
    });
  if (
    withdrawal &&
    (!deps.candidateConfigurations ||
      !deps.previousConfigurations ||
      deps.candidateConfigurations.size !== deps.previousConfigurations.size ||
      [...deps.previousConfigurations].some(
        ([id, config]) =>
          !deps.candidateConfigurations!.has(id) ||
          deps.candidateConfigurations!.get(id) !== config
      ))
  )
    throw new RoutingPolicyJournalError('withdrawal_configuration_changed');
  const transitionGuard = buildRoutingPolicyTransition(
    previous.plan,
    target.plan,
    {
      protectedPaths: deps.protectedPaths,
      forcePeerIds,
    }
  );
  const guard = repairMissingClassifier
    ? buildRoutingGuard(
        [
          ...transitionGuard.scopes,
          ...regionalRepairGuard(previous.plan, deps.protectedPaths).scopes,
        ],
        { protectedPaths: deps.protectedPaths }
      )
    : transitionGuard;
  const previousLinux = validatedBootstrap
      ? buildRoutingPlan(validatedBootstrap)
      : renderRoutingPolicyLinux(previous.plan),
    targetLinux = renderRoutingPolicyLinux(target.plan);
  try {
    await deps.preflightManagedState(previous.plan, target.plan);
    await deps.executor.prepare(targetLinux, {
      previousPlan: withdrawal?.resetNamespace ? undefined : previousLinux,
      knownPlans: withdrawal?.resetNamespace ? [] : [previousLinux],
      repairMissingClassifier,
    });
    await deps.guard.prepare(guard, null);
  } catch (error) {
    if (error instanceof RegionalControlUnavailableError) throw error;
    throw new RoutingPolicyJournalError('preflight_failed');
  }
  const interfaces = [
    ...new Set(
      [...previous.plan.interfaces, ...target.plan.interfaces].map(
        (i) => i.interfaceId
      )
    ),
  ];
  const basename = await deps.backups.create(interfaces, {
    candidateConfigurations: deps.candidateConfigurations,
    expectedPreviousConfigurations: deps.previousConfigurations,
    lifecycleIntent: deps.lifecycleIntent,
  });
  let pending: PendingPolicyTransition;
  try {
    pending = await deps.journal.prepare(
      {
        ...target,
        ...(repairMissingClassifier ? { repairMissingClassifier: true } : {}),
        ...(validatedBootstrap ? { bootstrap: validatedBootstrap } : {}),
        ...(withdrawal ? { withdrawal } : {}),
        stage: 'prepared',
        guardScopes: guard.scopes,
        backupBasenames: [basename],
        errorCode: null,
      },
      state.applied
    );
  } catch (error) {
    // Confirm no committed journal references the file before exact owned cleanup.
    const latest = await deps.journal.get();
    if (!latest.pending?.backupBasenames.includes(basename))
      await deps.backups.remove(basename).catch(() => {});
    throw error;
  }
  try {
    await deps.guard.install(guard);
    await deps.journal.advance(pending, 'prepared', 'guarded');
    await deps.guard.verify(guard);
    await deps.applyManagedState(target.plan, guard);
    await deps.guard.verify(guard);
    await deps.verifyManagedState(target.plan, guard, 'target');
    await deps.journal.advance(pending, 'guarded', 'peers');
    const classified = async () => {
      await deps.journal.advance(pending, 'peers', 'classified');
      await deps.verifyManagedState(target.plan, guard, 'target');
    };
    await deps.executor.apply(targetLinux, {
      previousPlan: withdrawal?.resetNamespace ? undefined : previousLinux,
      guardedTransition: {
        guard,
        knownPlans: withdrawal?.resetNamespace ? [] : [previousLinux],
        repairMissingClassifier,
        ...(targetLinux.nativeClassifier ? { onClassified: classified } : {}),
      },
    });
    // For a regional generation the executor performed its mandatory complete
    // Linux readback after the classified callback and the last Linux write.
    if (!targetLinux.nativeClassifier) {
      await classified();
      await deps.executor.verify(targetLinux, guard);
    }
    await deps.journal.advance(pending, 'classified', 'verified');
    await deps.journal.finishApplied(pending, async (tx) => {
      await deps.guard.remove(guard);
      await deps.executor.verify(targetLinux, null);
      await deps.verifyManagedState(target.plan, null, 'target');
      await deps.publishGroups(tx, target, false);
    });
  } catch (error) {
    await deps.journal
      .markRestoring(pending, safeFailure(error))
      .catch(() => {});
    return restorePendingRoutingPolicy(deps);
  }
  return { status: 'applied', cleanupPending: await cleanup(deps, pending) };
}
