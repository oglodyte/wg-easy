import { checkRegionalZones } from '#server/utils/regionalConntrack';
import { NativeRouting } from '#server/utils/nativeRouting';
import { execFile } from '#server/utils/cmd';
import {
  FWMARK_MASK,
  ROUTING_MARK_CHAIN,
  SITE_TO_SITE_TABLE_ID,
  ROUTING_TABLE_BASE,
  ROUTING_SLOT_MIN,
  ROUTING_SLOT_MAX,
  ROUTING_NAT_CHAIN,
  ROUTING_OWNER_COMMENT,
  ROUTING_PROGRAM_CHAIN_PREFIX,
  WG_EASY_ROUTE_PROTOCOL,
  formatMark,
  isOwnedRoutingRoute,
  isOwnedRoutingRule,
  isRoutingPriority,
  isRoutingTable,
  preflightRoutingOwnership,
  type ObservedMarkUse,
  type ObservedPolicyRule,
  type ObservedRoute,
  type ObservedRoutingChain,
  type ObservedRoutingState,
  routeCommand,
  type RoutingPlan,
} from '#server/utils/routing';
import {
  RoutingGuard,
  type RoutingGuardPlan,
} from '#server/utils/routingGuard';
import {
  assertRoutingPolicyChains,
  canonicalRoutingRule,
  routingRestoreRule,
} from '#server/utils/routingPolicyOwnership';

export type RoutingApplyPhase =
  | 'preflight'
  | 'routes'
  | 'rules'
  | 'transition_nat'
  | 'mark_activation'
  | 'final_nat'
  | 'cleanup'
  | 'verify';

type RunCommand = (
  executable: string,
  args?: readonly string[],
  options?: { input?: string; log?: boolean | string; maxOutputBytes?: number }
) => Promise<string>;

type ApplyOptions = {
  previousPlan?: RoutingPlan;
  afterPhase?: (phase: RoutingApplyPhase) => void | Promise<void>;
  guardedTransition?: {
    guard: RoutingGuardPlan;
    knownPlans: readonly RoutingPlan[];
    repairMissingClassifier?: boolean;
    /** Verify managed peers and filters after all writes, before final Linux readback. */
    onClassified?: () => Promise<void>;
  };
};

const OWNER_MARKER = `${ROUTING_OWNER_COMMENT} owner`;

function numeric(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^\d+$/.test(value)) return Number(value);
  return undefined;
}

function parseProtocol(value: unknown): number | undefined {
  const parsed = numeric(value);
  if (parsed !== undefined) return parsed;
  // iproute2 renders protocol 186 by its registered name in JSON output.
  if (value === 'bgp') return WG_EASY_ROUTE_PROTOCOL;
  return undefined;
}

function parseMark(value: unknown): { value: number; mask: number } | null {
  if (typeof value === 'number') {
    return { value: value >>> 0, mask: 0xffffffff };
  }
  if (typeof value !== 'string') return null;
  const match = value.match(/^(0x[0-9a-f]+|\d+)(?:\/(0x[0-9a-f]+|\d+))?$/i);
  if (!match?.[1]) return null;
  return {
    value: Number(match[1]) >>> 0,
    mask: match[2] ? Number(match[2]) >>> 0 : 0xffffffff,
  };
}

function parseJsonArray(output: string): Record<string, unknown>[] {
  if (!output.trim()) return [];
  const parsed: unknown = JSON.parse(output);
  if (!Array.isArray(parsed)) throw new Error('Expected command JSON array');
  return parsed.filter(
    (item): item is Record<string, unknown> =>
      typeof item === 'object' && item !== null
  );
}

function parseRules(
  output: string,
  family: 4 | 6,
  strict = false
): ObservedPolicyRule[] {
  return parseJsonArray(output).flatMap((item) => {
    const priority = numeric(item.priority ?? item.pref);
    const table = numeric(item.table);
    const mark = parseMark(
      item.fwmark !== undefined && item.fwmask !== undefined
        ? `${String(item.fwmark)}/${String(item.fwmask)}`
        : item.fwmark
    );
    if (
      strict &&
      ((priority !== undefined && isRoutingPriority(priority)) ||
        (table !== undefined && isRoutingTable(table)) ||
        (mark?.mask ?? 0) & FWMARK_MASK)
    ) {
      const allowed = [
        'family',
        'priority',
        'pref',
        'src',
        'dst',
        'fwmark',
        'fwmask',
        'protocol',
        'table',
        'action',
        'flags',
      ];
      if (
        priority === undefined ||
        table === undefined ||
        Object.keys(item).some((key) => !allowed.includes(key)) ||
        (item.src !== undefined && item.src !== 'all') ||
        (item.dst !== undefined && item.dst !== 'all') ||
        (item.action !== undefined && item.action !== 'to_tbl') ||
        (item.flags !== undefined &&
          (!Array.isArray(item.flags) || item.flags.length > 0))
      )
        throw new RoutingOwnershipConflictError(
          'Unsupported policy rule in the regional routing range'
        );
    }
    if (priority === undefined || table === undefined) return [];
    return [
      {
        family,
        priority,
        table,
        protocol: parseProtocol(item.protocol),
        ...(mark ? { fwmark: mark.value, mask: mark.mask } : {}),
      },
    ];
  });
}

function parseRoutes(output: string, family: 4 | 6): ObservedRoute[] {
  return parseJsonArray(output).flatMap((item) => {
    const table = numeric(item.table);
    if (table === undefined) return [];
    const rawPrefix = typeof item.dst === 'string' ? item.dst : 'default';
    const prefix =
      rawPrefix === 'default'
        ? family === 4
          ? '0.0.0.0/0'
          : '::/0'
        : rawPrefix.includes('/')
          ? rawPrefix
          : `${rawPrefix}/${family === 4 ? 32 : 128}`;
    return [
      {
        family,
        table,
        protocol: parseProtocol(item.protocol),
        prefix,
        type: item.type === 'unreachable' ? 'unreachable' : 'unicast',
        ...(typeof item.dev === 'string' ? { device: item.dev } : {}),
      },
    ];
  });
}

function parseRegionalRoutes(output: string): ObservedRoute[] {
  if (!output) return [];
  return output.split('\n').map((line) => {
    const fields =
      /^(4|6) ([0-9]+) ([0-9]+) ([bu]) ([0-9a-f.:]+\/[0-9]{1,3}) ([A-Za-z0-9_.-]+)$/.exec(
        line
      );
    if (!fields)
      throw new RoutingOwnershipConflictError(
        'Unsupported route attributes in a reserved routing table'
      );
    return {
      family: fields[1] === '4' ? 4 : 6,
      table: Number(fields[2]),
      protocol: Number(fields[3]),
      type: fields[4] === 'b' ? 'unreachable' : 'unicast',
      prefix: fields[5]!,
      ...(fields[6] === '-' ? {} : { device: fields[6] }),
    };
  });
}

function hasOwnerComment(line: string) {
  return line.includes(`--comment "${ROUTING_OWNER_COMMENT}`);
}

function parseIptablesState(
  mangle: string,
  nat: string
): Pick<
  ObservedRoutingState,
  'chains' | 'markUses' | 'ownedParentJumps' | 'ownedChainRules'
> {
  const tables = [
    { table: 'mangle' as const, output: mangle },
    { table: 'nat' as const, output: nat },
  ];
  const chains: ObservedRoutingChain[] = [];
  const markUses: ObservedMarkUse[] = [];
  const ownedParentJumps: NonNullable<
    ObservedRoutingState['ownedParentJumps']
  >[number][] = [];
  const ownedChainRules: NonNullable<
    ObservedRoutingState['ownedChainRules']
  >[number][] = [];

  for (const { table, output } of tables) {
    const lines = output.split('\n').map((line) => line.trim());
    const byChain = new Map<string, string[]>();
    for (const line of lines) {
      const name = line.match(/^-A (\S+) /)?.[1];
      if (!name) continue;
      const rules = byChain.get(name) ?? [];
      rules.push(line);
      byChain.set(name, rules);
    }
    const reservedChain =
      table === 'mangle' ? ROUTING_MARK_CHAIN : ROUTING_NAT_CHAIN;
    const exists = lines.some((line) => line.startsWith(`:${reservedChain} `));
    const owned = lines.some(
      (line) =>
        line.startsWith(`-A ${reservedChain} `) &&
        line.includes(`--comment "${OWNER_MARKER}"`)
    );
    const nonOwnedJump = lines.some(
      (line) =>
        line.includes(`-j ${reservedChain}`) &&
        !line.startsWith(`-A ${reservedChain} `) &&
        !hasOwnerComment(line)
    );
    if (exists || nonOwnedJump) {
      chains.push({
        table,
        name: reservedChain,
        owner: exists && owned && !nonOwnedJump ? 'wg-easy' : 'other',
      });
    }
    if (table === 'mangle') {
      for (const line of lines) {
        const name = line.match(/^:([^ ]+) /)?.[1];
        if (!name?.startsWith(ROUTING_PROGRAM_CHAIN_PREFIX)) continue;
        const rules = byChain.get(name) ?? [];
        chains.push({
          table,
          name,
          owner: rules.some((l) =>
            l.includes(`--comment "${ROUTING_OWNER_COMMENT} program `)
          )
            ? 'wg-easy'
            : 'other',
        });
        ownedChainRules.push(...rules.map((line) => ({ table, line })));
      }
    }

    for (const line of lines) {
      if (
        line.startsWith(`-A ${reservedChain} `) &&
        !line.includes(`--comment "${OWNER_MARKER}"`)
      ) {
        ownedChainRules.push({ table, line });
      }
    }

    for (const line of lines) {
      if (
        line.startsWith('-A ') &&
        line.includes(`-j ${reservedChain}`) &&
        !line.startsWith(`-A ${reservedChain} `) &&
        hasOwnerComment(line)
      ) {
        ownedParentJumps.push({ table, line });
      }
      const markMatch = line.match(
        /--(?:set-xmark|set-mark|mark) (0x[0-9a-f]+|\d+)(?:\/(0x[0-9a-f]+|\d+))?/i
      );
      if (!markMatch?.[1]) continue;
      markUses.push({
        value: Number(markMatch[1]) >>> 0,
        mask: markMatch[2] ? Number(markMatch[2]) >>> 0 : 0xffffffff,
        owner: hasOwnerComment(line) ? 'wg-easy' : 'other',
      });
    }
  }

  return { chains, markUses, ownedParentJumps, ownedChainRules };
}

function replaceAppendWithInsert(args: readonly string[]) {
  if (args[0] !== '-A' || !args[1]) return [...args];
  return ['-I', args[1], '1', ...args.slice(2)];
}

const restoreRule = routingRestoreRule;
const canonicalizeIptablesRule = canonicalRoutingRule;

function renderRestoreDocument({
  table,
  chain,
  rules,
  jumps,
  observed,
  children = [],
}: {
  table: 'mangle' | 'nat';
  chain: string;
  rules: readonly string[][];
  jumps: readonly string[][];
  observed: ObservedRoutingState;
  children?: NonNullable<RoutingPlan['classifier']>['children'];
}) {
  const lines = [
    `*${table}`,
    `:${chain} - [0:0]`,
    ...children.map((c) => `:${c.name} - [0:0]`),
    `-F ${chain}`,
    ...children.map((c) => `-F ${c.name}`),
    ...(observed.ownedParentJumps ?? [])
      .filter((jump) => jump.table === table)
      .map(({ line }) => line.replace(/^-A /, '-D ')),
    `-A ${chain} -m comment --comment "${OWNER_MARKER}"`,
    ...rules.map(restoreRule),
    ...children.flatMap((c) => c.rules.map(restoreRule)),
    ...jumps.map((args) => restoreRule(replaceAppendWithInsert(args))),
    'COMMIT',
    '',
  ];
  return lines.join('\n');
}

function routeKey(route: {
  family: 4 | 6;
  table: number;
  protocol?: number;
  prefix: string;
  type?: 'unicast' | 'unreachable';
  device?: string;
}) {
  return [
    route.family,
    route.table,
    route.protocol,
    route.prefix,
    route.type ?? 'unicast',
    route.device ?? '',
  ].join(':');
}

function ruleKey(rule: ObservedPolicyRule) {
  return [
    rule.family,
    rule.priority,
    rule.table,
    rule.protocol,
    rule.fwmark ?? '',
    rule.mask ?? '',
  ].join(':');
}

function deleteRouteArgs(route: ObservedRoute) {
  return [
    `-${route.family}`,
    'route',
    'del',
    ...(route.type === 'unreachable' ? ['unreachable'] : []),
    route.prefix,
    'table',
    String(route.table),
    'proto',
    String(WG_EASY_ROUTE_PROTOCOL),
  ];
}

function deleteRuleArgs(rule: ObservedPolicyRule) {
  return [
    `-${rule.family}`,
    'rule',
    'del',
    ...(rule.fwmark !== undefined && rule.mask !== undefined
      ? ['fwmark', `${formatMark(rule.fwmark)}/${formatMark(rule.mask)}`]
      : []),
    'priority',
    String(rule.priority),
    'table',
    String(rule.table),
    'protocol',
    String(WG_EASY_ROUTE_PROTOCOL),
  ];
}

function deduplicateRules(rules: readonly string[][]) {
  const byRule = new Map(rules.map((rule) => [rule.join('\u0000'), rule]));
  return [...byRule.values()];
}

function setMismatch(
  label: string,
  observed: Set<string>,
  desired: Set<string>
) {
  const missing = [...desired]
    .filter((item) => !observed.has(item))
    .slice(0, 3);
  const unexpected = [...observed]
    .filter((item) => !desired.has(item))
    .slice(0, 3);
  return missing.length > 0 || unexpected.length > 0
    ? `${label} mismatch (missing: ${missing.join(', ') || 'none'}; unexpected: ${unexpected.join(', ') || 'none'})`
    : null;
}

export class RoutingOwnershipConflictError extends Error {}

export class RoutingExecutor {
  readonly #run: RunCommand;
  readonly #native: NativeRouting;
  #lastRegionalRoutes?: { bytes: string; routes: readonly ObservedRoute[] };

  #regionalRoutes(bytes: string) {
    if (this.#lastRegionalRoutes?.bytes === bytes)
      return this.#lastRegionalRoutes.routes;
    const routes = Object.freeze(
      parseRegionalRoutes(bytes).map((route) => Object.freeze(route))
    );
    // Compare the entire fresh dump. A changed route goes through normal parsing.
    this.#lastRegionalRoutes = { bytes, routes };
    return routes;
  }

  constructor(run: RunCommand = execFile, native = new NativeRouting(run)) {
    this.#run = run;
    this.#native = native;
  }

  async observe(regional = false): Promise<ObservedRoutingState> {
    const [rules4, rules6, routes4, routes6, mangle, nat] = await Promise.all([
      this.#run('ip', ['-j', '-4', 'rule', 'show']),
      this.#run('ip', ['-j', '-6', 'rule', 'show']),
      regional
        ? this.#run(
            '/usr/local/bin/wg-easy-regional-observe',
            [
              'routes',
              String(SITE_TO_SITE_TABLE_ID),
              String(ROUTING_TABLE_BASE + ROUTING_SLOT_MIN),
              String(ROUTING_TABLE_BASE + ROUTING_SLOT_MAX),
            ],
            { log: false, maxOutputBytes: 8 * 1024 * 1024 }
          )
        : this.#run('ip', ['-j', '-4', 'route', 'show', 'table', 'all']),
      regional
        ? ''
        : this.#run('ip', ['-j', '-6', 'route', 'show', 'table', 'all']),
      this.#run('iptables-save', ['-t', 'mangle']),
      this.#run('iptables-save', ['-t', 'nat']),
    ]);
    const iptables = parseIptablesState(mangle, nat);
    return {
      policyRules: [
        ...parseRules(rules4, 4, regional),
        ...parseRules(rules6, 6, regional),
      ],
      routes: regional
        ? this.#regionalRoutes(routes4)
        : [...parseRoutes(routes4, 4), ...parseRoutes(routes6, 6)],
      ...iptables,
      rawIptables: { mangle, nat },
    };
  }

  async verifyRegionalClassifierAbsent() {
    await this.#native.verify('wg_easy_regions', null);
  }

  async checkRegionalControl() {
    const tables = await this.#native.inventory();
    return tables.some(
      (entry) =>
        entry.table?.family === 'ip' && entry.table.name === 'wg_easy_regions'
    );
  }

  async capabilityPreflight() {
    await Promise.all([
      this.#run('ip', ['-Version']),
      this.#run('iptables', ['--version']),
      this.#run('iptables-restore', ['--version']),
    ]);
  }

  async apply(plan: RoutingPlan, options: ApplyOptions = {}) {
    if (plan.classifier && !options.guardedTransition) {
      throw new Error('Guarded policy classifier execution is unavailable');
    }
    let mutationStarted = false;
    try {
      await this.#applyOnce(plan, {
        afterPhase: options.afterPhase,
        guardedTransition: options.guardedTransition,
        previousNatRules: options.previousPlan?.natChainRules,
        previousNatJump: options.previousPlan?.parentNatJump,
        onMutation: () => {
          mutationStarted = true;
        },
      });
    } catch (error) {
      if (
        !mutationStarted ||
        !options.previousPlan ||
        options.guardedTransition
      )
        throw error;
      try {
        await this.#applyOnce(options.previousPlan, {
          previousNatRules: [],
          previousNatJump: null,
          onMutation: () => {},
        });
      } catch (rollbackError) {
        throw new AggregateError(
          [error, rollbackError],
          'Routing apply failed and the last safe plan could not be restored',
          { cause: rollbackError }
        );
      }
      throw error;
    }
  }

  /** Validate complete replacement documents before any guard or peer mutation. */
  async prepare(
    plan: RoutingPlan,
    {
      previousPlan,
      knownPlans = [],
      repairMissingClassifier = false,
    }: {
      repairMissingClassifier?: boolean;
      previousPlan?: RoutingPlan;
      knownPlans?: readonly RoutingPlan[];
    } = {}
  ) {
    if (repairMissingClassifier) {
      if (!previousPlan?.nativeClassifier)
        throw new RoutingOwnershipConflictError(
          'No verified regional policy to repair'
        );
      // The independent fallback and every other route/rule must still match.
      await this.verifyRegionalClassifierAbsent();
      await this.verify(
        { ...previousPlan, nativeClassifier: undefined },
        null,
        { regionalObservation: true }
      );
    } else if (previousPlan?.nativeClassifier || plan.nativeClassifier) {
      await this.#native.verify(
        'wg_easy_regions',
        previousPlan?.nativeClassifier ?? null
      );
    }
    await this.#preparePlan(plan, {
      previousNatRules: previousPlan?.natChainRules,
      previousNatJump: previousPlan?.parentNatJump,
      knownPlans,
      repairMissingClassifier,
      admissionPlans: previousPlan ? [previousPlan] : knownPlans,
    });
  }

  async #preparePlan(
    plan: RoutingPlan,
    {
      previousNatRules = [],
      previousNatJump = null,
      knownPlans,
      admissionPlans,
      repairMissingClassifier = false,
    }: {
      repairMissingClassifier?: boolean;
      admissionPlans?: readonly RoutingPlan[];
      previousNatRules?: readonly string[][];
      previousNatJump?: string[] | null;
      knownPlans?: readonly RoutingPlan[];
    }
  ) {
    const strict = knownPlans !== undefined;
    const plans = [plan, ...(knownPlans ?? [])];
    const nativeTransition = plans.some((p) => p.nativeClassifier);
    const [before] = await Promise.all([
      this.observe(nativeTransition),
      this.capabilityPreflight(),
    ]);
    if (
      !strict &&
      before.chains.some((c) => c.name.startsWith(ROUTING_PROGRAM_CHAIN_PREFIX))
    )
      throw new RoutingOwnershipConflictError(
        'Guarded classifier recovery is required'
      );
    const preflight = preflightRoutingOwnership(before);
    if (!preflight.ok) {
      throw new RoutingOwnershipConflictError(
        preflight.conflicts.map(({ description }) => description).join('; ')
      );
    }

    const transitionNatRules = deduplicateRules([
      ...previousNatRules,
      ...plan.natChainRules,
    ]);
    const transitionNatJumps =
      transitionNatRules.length > 0
        ? [plan.parentNatJump ?? previousNatJump!]
        : [];
    const native = this.#native;
    const knownNative = plans.map((p) => p.nativeClassifier ?? null);
    if (knownPlans?.length === 0 || repairMissingClassifier)
      knownNative.push(null);
    if (nativeTransition)
      await native.replace(
        'wg_easy_regions',
        plan.nativeClassifier ?? null,
        knownNative,
        true
      );

    if (nativeTransition)
      await checkRegionalZones(
        this.#run,
        plan.regionalZones ?? [],
        (knownPlans ?? []).flatMap((p) => p.regionalZones ?? [])
      );
    const retainedRoutes = nativeTransition
      ? new Set(
          (admissionPlans ?? plans).flatMap((p) => p.routes.map(routeKey))
        )
      : null;
    const retainedRules = nativeTransition
      ? new Set(
          (admissionPlans ?? plans).flatMap((p) => p.policyRules.map(ruleKey))
        )
      : null;
    const assertKnown = (state: ObservedRoutingState) => {
      if (retainedRoutes && retainedRules) {
        if (
          !preflightRoutingOwnership(state).ok ||
          state.routes.some(
            (r) => isOwnedRoutingRoute(r) && !retainedRoutes.has(routeKey(r))
          ) ||
          state.policyRules.some(
            (r) => isOwnedRoutingRule(r) && !retainedRules.has(ruleKey(r))
          )
        )
          throw new RoutingOwnershipConflictError(
            'Unrecognized route or rule in a reserved regional routing table'
          );
      }
      if (strict) {
        if (!state.rawIptables)
          throw new Error('Routing policy observation is unavailable');
        assertRoutingPolicyChains(state.rawIptables, plans, {
          transitionNatRules,
          transitionNatJumps,
        });
      }
    };
    assertKnown(before);
    const transitionNatDocument = renderRestoreDocument({
      table: 'nat',
      chain: ROUTING_NAT_CHAIN,
      rules: transitionNatRules,
      jumps:
        transitionNatRules.length > 0
          ? [plan.parentNatJump ?? previousNatJump!]
          : [],
      observed: before,
    });
    // A snapshot-only refresh usually leaves both legacy tables byte-for-byte
    // equivalent. Preserve them, including their counters, after full ownership
    // verification. A cold, mixed or partially installed state takes the normal path.
    let preserveLegacy = false;
    if (
      nativeTransition &&
      before.rawIptables &&
      transitionNatRules.length === plan.natChainRules.length
    ) {
      try {
        assertRoutingPolicyChains(before.rawIptables, [plan], { final: true });
        preserveLegacy = true;
      } catch {
        // The earlier multi-generation check established ownership.
      }
    }
    if (!preserveLegacy) {
      await this.#testRestore(transitionNatDocument);
      await this.#testRestore(
        renderRestoreDocument({
          table: 'mangle',
          chain: ROUTING_MARK_CHAIN,
          rules: plan.markChainRules,
          jumps: plan.parentMarkJumps.map(({ args }) => args),
          observed: before,
          children: plan.classifier?.children,
        })
      );
      await this.#testRestore(
        renderRestoreDocument({
          table: 'nat',
          chain: ROUTING_NAT_CHAIN,
          rules: plan.natChainRules,
          jumps: plan.parentNatJump ? [plan.parentNatJump] : [],
          observed: before,
        })
      );
    }
    return {
      before,
      preserveLegacy,
      transitionNatDocument,
      assertKnown,
      nativeTransition,
      native,
      knownNative,
    };
  }

  async #applyOnce(
    plan: RoutingPlan,
    {
      afterPhase,
      previousNatRules = [],
      previousNatJump = null,
      onMutation,
      guardedTransition,
    }: {
      afterPhase?: ApplyOptions['afterPhase'];
      previousNatRules?: readonly string[][];
      previousNatJump?: string[] | null;
      onMutation: () => void;
      guardedTransition?: ApplyOptions['guardedTransition'];
    }
  ) {
    const {
      before,
      preserveLegacy,
      transitionNatDocument,
      assertKnown,
      nativeTransition,
      native,
      knownNative,
    } = await this.#preparePlan(plan, {
      previousNatRules,
      previousNatJump,
      knownPlans: guardedTransition?.knownPlans,
      repairMissingClassifier: guardedTransition?.repairMissingClassifier,
    });
    const checkpoint = async (phase: RoutingApplyPhase, changed = true) => {
      await afterPhase?.(phase);
      if (guardedTransition && (changed || afterPhase))
        await new RoutingGuard(this.#run).verify(guardedTransition.guard);
    };
    await checkpoint('preflight');

    if (nativeTransition) {
      const installed = new Set(
        before.routes.filter(isOwnedRoutingRoute).map((r) => routeKey(r))
      );
      const changes = plan.routes.filter((r) => !installed.has(routeKey(r)));
      onMutation();
      await this.#batchRoutes(changes.map((r) => routeCommand(r).args));
    } else
      for (const route of plan.routes) {
        onMutation();
        await this.#run(route.command.executable, route.command.args);
      }
    await checkpoint('routes');

    let rulesChanged = false;
    const existingRuleKeys = new Set(
      before.policyRules
        .filter(({ protocol }) => protocol === WG_EASY_ROUTE_PROTOCOL)
        .map((rule) => ruleKey(rule))
    );
    for (const rule of plan.policyRules) {
      if (existingRuleKeys.has(ruleKey(rule))) continue;
      rulesChanged = true;
      onMutation();
      await this.#run(rule.command.executable, rule.command.args);
    }
    await checkpoint('rules', rulesChanged);

    onMutation();
    if (!preserveLegacy) await this.#restore(transitionNatDocument);
    await checkpoint('transition_nat', !preserveLegacy);

    const afterNat = await this.observe(nativeTransition);
    assertKnown(afterNat);
    if (nativeTransition) {
      const routes = new Set(
        afterNat.routes.filter(isOwnedRoutingRoute).map((r) => routeKey(r))
      );
      const rules = new Set(
        afterNat.policyRules.filter(isOwnedRoutingRule).map((r) => ruleKey(r))
      );
      if (
        plan.routes.some((r) => !routes.has(routeKey(r))) ||
        plan.policyRules.some((r) => !rules.has(ruleKey(r)))
      ) {
        throw new Error(
          'Prepared regional policy routes or rules are incomplete'
        );
      }
    }
    if (preserveLegacy)
      assertRoutingPolicyChains(afterNat.rawIptables!, [plan], { final: true });
    else
      await this.#restore(
        renderRestoreDocument({
          table: 'mangle',
          chain: ROUTING_MARK_CHAIN,
          rules: plan.markChainRules,
          jumps: plan.parentMarkJumps.map(({ args }) => args),
          observed: afterNat,
          children: plan.classifier?.children,
        })
      );
    if (nativeTransition)
      await native.replace(
        'wg_easy_regions',
        plan.nativeClassifier ?? null,
        knownNative,
        false
      );
    await checkpoint('mark_activation');

    if (!preserveLegacy) {
      const afterMark = await this.observe(nativeTransition);
      assertKnown(afterMark);
      await this.#restore(
        renderRestoreDocument({
          table: 'nat',
          chain: ROUTING_NAT_CHAIN,
          rules: plan.natChainRules,
          jumps: plan.parentNatJump ? [plan.parentNatJump] : [],
          observed: afterMark,
        })
      );
    }
    await checkpoint('final_nat', !preserveLegacy);

    const desiredRoutes = new Set(plan.routes.map(routeKey));
    const desiredRules = new Set(plan.policyRules.map(ruleKey));
    const afterActivation = await this.observe(nativeTransition);
    assertKnown(afterActivation);
    const retainedChildren = new Set(
      plan.classifier?.children.map((c) => c.name) ?? []
    );
    const staleChildren = afterActivation.chains.filter(
      (c) =>
        c.table === 'mangle' &&
        c.name.startsWith(ROUTING_PROGRAM_CHAIN_PREFIX) &&
        !retainedChildren.has(c.name)
    );
    if (staleChildren.length)
      await this.#restore(
        [
          '*mangle',
          ...staleChildren.flatMap((c) => [`-F ${c.name}`, `-X ${c.name}`]),
          'COMMIT',
          '',
        ].join('\n')
      );
    const staleRoutes: string[][] = [];
    for (const route of afterActivation.routes) {
      if (isOwnedRoutingRoute(route) && !desiredRoutes.has(routeKey(route))) {
        if (nativeTransition) staleRoutes.push(deleteRouteArgs(route));
        else await this.#run('ip', deleteRouteArgs(route));
      }
    }
    if (staleRoutes.length) await this.#batchRoutes(staleRoutes);
    const retainedRuleKeys = new Set<string>();
    for (const rule of afterActivation.policyRules) {
      if (!isOwnedRoutingRule(rule)) continue;
      const key = ruleKey(rule);
      if (!desiredRules.has(key) || retainedRuleKeys.has(key)) {
        await this.#run('ip', deleteRuleArgs(rule));
      } else {
        retainedRuleKeys.add(key);
      }
    }
    await checkpoint('cleanup');
    await guardedTransition?.onClassified?.();
    await this.verify(plan, guardedTransition?.guard);
    await checkpoint('verify');
  }

  async #batchRoutes(commands: readonly string[][]) {
    if (commands.length > 40000)
      throw new Error('Regional route batch budget exceeded');
    for (const family of ['-4', '-6']) {
      const batch = commands.filter((args) => args[0] === family);
      for (let i = 0; i < batch.length; i += 1024) {
        const input =
          batch
            .slice(i, i + 1024)
            .map((args) => {
              if (
                !args.slice(1).every((arg) => /^[a-zA-Z0-9_.:/-]+$/.test(arg))
              )
                throw new Error('Invalid route batch argument');
              return args.slice(1).join(' ');
            })
            .join('\n') + '\n';
        await this.#run('ip', [family, '-batch', '-'], { input, log: false });
      }
    }
  }
  /** Read-only whole Linux verification; an explicit null requires guard absence. */
  async verify(
    plan: RoutingPlan,
    guard?: RoutingGuardPlan | null,
    {
      allowUninstalledInactiveBaseline = false,
      regionalObservation = false,
    } = {}
  ) {
    if (plan.classifier && guard === undefined)
      throw new Error('Routing policy guard observation is required');
    // A v1 installation without routing work may lack the inactive roots.
    // Managed-CIDR bypass rules cannot be reached without their parent jumps.
    const mayLackRoots =
      allowUninstalledInactiveBaseline &&
      guard === null &&
      !plan.classifier &&
      plan.routes.length === 0 &&
      plan.policyRules.length === 0 &&
      plan.markChainRules.every((rule) => rule.at(-1) === 'RETURN') &&
      plan.natChainRules.length === 0 &&
      plan.parentMarkJumps.length === 0 &&
      plan.parentNatJump === null;
    const native = this.#native;
    const [verified] = await Promise.all([
      this.observe(regionalObservation || !!plan.nativeClassifier),
      guard === undefined
        ? undefined
        : new RoutingGuard(this.#run).verify(guard),
      (plan.nativeClassifier || regionalObservation) && guard === null
        ? native.verify('wg_easy_region_guard', null)
        : undefined,
      plan.nativeClassifier
        ? native.verify('wg_easy_regions', plan.nativeClassifier)
        : undefined,
    ]);
    if (guard !== undefined) {
      if (!verified.rawIptables)
        throw new Error('Routing policy observation is unavailable');
      assertRoutingPolicyChains(verified.rawIptables, [plan], {
        final: !mayLackRoots,
      });
    }
    const desiredRoutes = new Set(plan.routes.map(routeKey));
    const desiredRules = new Set(plan.policyRules.map(ruleKey));
    const verifiedOwnership = preflightRoutingOwnership(verified);
    if (!verifiedOwnership.ok) {
      throw new RoutingOwnershipConflictError(
        verifiedOwnership.conflicts
          .map(({ description }) => description)
          .join('; ')
      );
    }
    const ownedRoutes = verified.routes.filter(isOwnedRoutingRoute);
    const observedRouteKeys = new Set(
      ownedRoutes.map((route) => routeKey(route))
    );
    const ownedRules = verified.policyRules.filter(isOwnedRoutingRule);
    const observedRuleKeys = new Set(ownedRules.map((rule) => ruleKey(rule)));
    const ownedChainRules = verified.ownedChainRules ?? [];
    const observedChainRules = new Set(
      ownedChainRules.map(
        ({ table, line }) => `${table}:${canonicalizeIptablesRule(line)}`
      )
    );
    const verifiedChains = new Set(
      verified.chains
        .filter(({ owner }) => owner === 'wg-easy')
        .map(({ table, name }) => `${table}:${name}`)
    );
    const expectedMarkRules =
      mayLackRoots && !verifiedChains.has(`mangle:${ROUTING_MARK_CHAIN}`)
        ? []
        : plan.markChainRules;
    const desiredChainRules = new Set([
      ...expectedMarkRules.map(
        (args) => `mangle:${canonicalizeIptablesRule(restoreRule(args))}`
      ),
      ...(plan.classifier?.children.flatMap((c) => c.rules) ?? []).map(
        (args) => `mangle:${canonicalizeIptablesRule(restoreRule(args))}`
      ),
      ...plan.natChainRules.map(
        (args) => `nat:${canonicalizeIptablesRule(restoreRule(args))}`
      ),
    ]);
    const ownedParentJumps = verified.ownedParentJumps ?? [];
    const observedParentJumps = new Set(
      ownedParentJumps.map(({ table, line }) => `${table}:${line}`)
    );
    const desiredParentJumps = new Set([
      ...plan.parentMarkJumps.map(({ args }) => `mangle:${restoreRule(args)}`),
      ...(plan.parentNatJump ? [`nat:${restoreRule(plan.parentNatJump)}`] : []),
    ]);
    const verificationIssues = [
      ownedRoutes.length !== desiredRoutes.size
        ? `route count mismatch (observed ${ownedRoutes.length}; desired ${desiredRoutes.size})`
        : null,
      ownedRules.length !== desiredRules.size
        ? `rule count mismatch (observed ${ownedRules.length}; desired ${desiredRules.size})`
        : null,
      ownedChainRules.length !== desiredChainRules.size
        ? `chain-rule count mismatch (observed ${ownedChainRules.length}; desired ${desiredChainRules.size})`
        : null,
      ownedParentJumps.length !== desiredParentJumps.size
        ? `parent-jump count mismatch (observed ${ownedParentJumps.length}; desired ${desiredParentJumps.size})`
        : null,
      setMismatch('routes', observedRouteKeys, desiredRoutes),
      setMismatch('rules', observedRuleKeys, desiredRules),
      setMismatch('chain rules', observedChainRules, desiredChainRules),
      setMismatch('parent jumps', observedParentJumps, desiredParentJumps),
      !mayLackRoots && !verifiedChains.has(`mangle:${ROUTING_MARK_CHAIN}`)
        ? `missing owned mangle chain ${ROUTING_MARK_CHAIN}`
        : null,
      !mayLackRoots && !verifiedChains.has(`nat:${ROUTING_NAT_CHAIN}`)
        ? `missing owned nat chain ${ROUTING_NAT_CHAIN}`
        : null,
    ].filter((issue): issue is string => issue !== null);
    if (verificationIssues.length > 0) {
      throw new Error(
        `Routing verification did not observe the complete plan: ${verificationIssues.join('; ')}`
      );
    }
  }

  async #restore(document: string) {
    await this.#testRestore(document);
    await this.#run('iptables-restore', ['--noflush'], {
      input: document,
      log: 'iptables-restore --noflush <generated-rules>',
    });
  }

  async #testRestore(document: string) {
    await this.#run('iptables-restore', ['--test', '--noflush'], {
      input: document,
      log: 'iptables-restore --test --noflush <generated-rules>',
    });
  }
}

export const routingExecutorTestExports = {
  parseProtocol,
  parseRules,
  parseRoutes,
  parseIptablesState,
  renderRestoreDocument,
};
