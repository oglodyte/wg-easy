import { RegionalStore } from "../../src/server/database/repositories/regional/service";
import { RegionalRefreshQueue } from "../../src/server/routing/regionalRefreshQueue";
import type { RegionalCountry } from "../../src/shared/utils/regionalCountries";
import { InactiveSetTrial } from "../regional-routing/inactive-sets";
/** Synthetic application-service proof; no real application volume or host network. */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { wg } from "../../src/server/utils/wgHelper";
import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createNodeSqliteDatabase } from "../../src/server/database/nodeSqlite";
import * as schema from "../../src/server/database/schema";
import { ClientService } from "../../src/server/database/repositories/client/service";
import { ClientUpdateSchema } from "../../src/server/database/repositories/client/types";
import { InterfaceService } from "../../src/server/database/repositories/interface/service";
import { RoutingGenerationSnapshotService } from "../../src/server/database/repositories/runtime/generationSnapshot";
import { RoutingPolicyRuntimeService } from "../../src/server/database/repositories/runtime/policyService";
import { RuntimeStateService } from "../../src/server/database/repositories/runtime/service";
import { deriveClientPublicKey } from "../../src/server/utils/clientCredentials";
import { RoutingGroupService } from "../../src/server/database/repositories/routingGroup/service";
import { normalizeRegionalSnapshot } from "../../src/server/utils/regionalSnapshots";
import { bumpDesiredRevision } from "../../src/server/database/repositories/runtime/service";
import {
  NativeRouting,
  RegionalControlUnavailableError,
} from "../../src/server/utils/nativeRouting";
import { RoutingExecutor } from "../../src/server/utils/routingExecutor";
import { renderRoutingPolicyLinux } from "../../src/server/utils/routingPolicyLinux";
import { execFile } from "../../src/server/utils/cmd";
import { firewall } from "../../src/server/utils/firewall";
import { buildRoutingPlan } from "../../src/server/utils/routing";
import { buildRoutingGuard } from "../../src/server/utils/routingGuard";
import {
  RoutingPolicyApplication,
  createRoutingPolicyApplicationPorts,
} from "../../src/server/utils/routingPolicyApplication";
import { buildPolicyBootstrapBaseline } from "../../src/server/utils/routingPolicyBootstrap";
import {
  prepareDesiredRoutingConfigurations,
  specializePrivateRoutingGeneration,
} from "../../src/server/utils/routingPolicyGeneration";

if (
  process.platform !== "linux" ||
  process.getuid?.() !== 0 ||
  process.env.WG_EASY_RUN_PRIVILEGED_TESTS !== "1"
)
  throw new Error("Explicit privileged isolated staging execution required");
process.umask(0o077);
const run = (binary: string, args: readonly string[] = []) =>
  execFile(binary, args, { log: false });
const key = () => randomBytes(32).toString("base64");
let stage = "setup";
function checkpoint(value: string) {
  stage = value;
  console.log(JSON.stringify({ applicationProbeStage: value }));
}
function provider(root: string) {
  const store = createNodeSqliteDatabase(path.join(root, "test.db"), schema),
    db = store.db;
  return {
    store,
    db,
    clients: new ClientService(db),
    interfaces: new InterfaceService(db),
    runtime: new RuntimeStateService(db),
    routingGeneration: new RoutingGenerationSnapshotService(db),
    routingPolicy: new RoutingPolicyRuntimeService(db),
  };
}
async function worker(root: string) {
  assert(/^\/tmp\/wge-policy-application-[A-Za-z0-9]+$/.test(root));
  assert.equal(
    await fs.readFile(path.join(root, "owner"), "utf8"),
    "wg-easy isolated application proof\n",
  );
  const p = provider(root),
    ports = createRoutingPolicyApplicationPorts(root),
    down = ports.devices.down.bind(ports.devices);
  ports.devices.down = async (id, config) => {
    await down(id, config);
    if (id === "wg0") process.kill(process.pid, "SIGKILL");
  };
  await new RoutingPolicyApplication(ports, false).reconcile(p, [
    { interfaceId: "wg0", action: "restart" },
  ]);
  throw new Error("Expected worker termination");
}
async function coldWorker(root: string) {
  assert(/^\/tmp\/wge-policy-application-[A-Za-z0-9]+$/.test(root));
  assert.equal(
    await fs.readFile(path.join(root, "owner"), "utf8"),
    "wg-easy isolated application proof\n",
  );
  const p = provider(root),
    ports = createRoutingPolicyApplicationPorts(root),
    app = new RoutingPolicyApplication(ports, false),
    previous = await p.routingPolicy.get();
  assert.ok(previous.pending);
  assert.notEqual(previous.applied!.plan.namespaceId, await ports.namespace());
  try {
    assert.equal((await app.reconcile(p, [])).runtime.status, "applied");
    const state = await p.routingPolicy.get();
    assert.equal(state.pending, null);
    assert.equal(state.applied!.plan.namespaceId, await ports.namespace());
    assert.equal(state.runtime.appliedRevision, state.runtime.desiredRevision);
    await ports.guard.verify(null, { families: [4, 6] });
    console.log(
      JSON.stringify({
        coldPendingNamespaceRecovery: "PASS",
        oldDevicesNotRequired: true,
        newDevicesVerified: true,
      }),
    );
    await app.reconcile(p, [], true);
  } finally {
    await p.store.close();
  }
}
const persistedRegions=process.env.WG_EASY_REGIONAL_STORAGE_PROOF==="1";

async function refreshFixture(p:ReturnType<typeof provider>,country:RegionalCountry,prefixes:string[]){
  const store=new RegionalStore(p.db);
  const snapshot=normalizeRegionalSnapshot(country,prefixes);
  const queue=new RegionalRefreshQueue(store,async()=>{},async()=>({unchanged:false,snapshot,etag:null,lastModified:null}));
  const result=await queue.refresh(country);
  if(result.state==="review"){
    const review=await store.review(country,snapshot.digest);
    assert.equal(review.candidateDigest,snapshot.digest);
    await store.reapply(country,"approve",snapshot.digest);
  }else assert.ok(["selected","unchanged"].includes(result.state));
  await queue.stop();
}

async function injectRegions(
  p: ReturnType<typeof provider>,
  ports: ReturnType<typeof createRoutingPolicyApplicationPorts>,
  syntheticHealth = true,
) {
  // Isolate coordinator/fault timing from external handshake timing. A separate
  // live tunnel lab proves packet traversal; keep this synthetic input explicit.
  const dump = ports.dump;
  if (syntheticHealth)
    ports.dump = async (id) =>
      (await dump(id)).map((peer) =>
        id === "awg1"
          ? {
              ...peer,
              endpoint: "127.0.0.1:62003",
              latestHandshakeAt: new Date(),
            }
          : peer,
      );
  let reduced = false;
  const lists = JSON.parse(await fs.readFile("/tmp/lists.json", "utf8"));
  const snaps = ["RU", "AX"].map((code) =>
    normalizeRegionalSnapshot(code, lists[code]),
  );
  const reducedSnaps = snaps.map((s) =>
    s.country === "AX" ? normalizeRegionalSnapshot("AX", lists.AX.slice(1)) : s,
  );
  if(persistedRegions) return async(value:boolean)=>{
    await refreshFixture(p,"AX",value?lists.AX.slice(1):lists.AX);
  };
  const read = p.routingGeneration.readPrivateDesiredGeneration.bind(
    p.routingGeneration,
  );
  p.routingGeneration.readPrivateDesiredGeneration = async () => {
    const generation = await read();
    generation.snapshot = {
      ...generation.snapshot,
      regionalSnapshots: reduced ? reducedSnaps : snaps,
      groups: generation.snapshot.groups.map((group) => ({
        ...group,
        routedIpv4Prefixes: [],
        destinationCountries: ["RU", "AX"],
      })),
    };
    return generation;
  };
  return (value: boolean) => {
    reduced = value;
  };
}

async function regionalWorker(root: string, fault: string) {
  assert(/^\/tmp\/wge-policy-application-[A-Za-z0-9]+$/.test(root));
  assert.equal(
    await fs.readFile(path.join(root, "owner"), "utf8"),
    "wg-easy isolated application proof\n",
  );
  const p = provider(root),
    ports = createRoutingPolicyApplicationPorts(root);
  await injectRegions(p, ports);
  ports.executor = new RoutingExecutor(
    async (binary, args = [], options = {}) => {
      if (
        fault === "batch" &&
        binary === "ip" &&
        args.includes("-batch") &&
        options.input
      ) {
        const batch = options.input.trimEnd().split("\n");
        assert(batch.length >= 17);
        await execFile(binary, args, {
          ...options,
          input: batch.slice(0, 17).join("\n") + "\n",
        });
        process.kill(process.pid, "SIGKILL");
      }
      const output = await execFile(binary, args, options);
      if (
        fault === "classifier" &&
        binary === "nft" &&
        !args.includes("-c") &&
        options.input?.includes('"name":"wg_easy_regions"')
      )
        process.kill(process.pid, "SIGKILL");
      return output;
    },
  );
  await new RoutingPolicyApplication(ports, false).reconcile(p, []);
  throw new Error("Fault was not reached");
}

async function seedRegionalGroup(p: ReturnType<typeof provider>) {
  const clients = await p.clients.getAll();
  const groups=new RoutingGroupService(p.db);
  const input={
    name: "regional-fixture",
    enabled: !persistedRegions,
    natEnabled: true,
    allExitsDownPolicy: "block" as const,
    routedIpv4Prefixes: persistedRegions?[]:["8.8.8.8/32"],
    ...(persistedRegions?{destinationCountries:["RU","AX"] as RegionalCountry[]}:{}),
    excludedIpv4Prefixes: [],
    memberClientIds: [clients.find((c) => c.name === "member")!.id],
    exits: [
      {
        clientId: clients.find((c) => c.interfaceId === "awg1")!.id,
        priority: 0,
        enabled: true,
      },
    ],
  };
  const {group}=await groups.createAggregate(input);
  if(persistedRegions){
    const lists=JSON.parse(await fs.readFile("/tmp/lists.json","utf8"));
    for(const code of ["RU","AX"] as const)await refreshFixture(p,code,lists[code]);
    await groups.updateAggregate(group.id,{...input,enabled:true});
  }
  return clients;
}

// Install only in the disposable live fixture. The normal application uses
// its packaged native backend and the ordinary coordinator/recovery paths.
function inactiveTrial(
  root: string,
  p: ReturnType<typeof provider>,
  ports: ReturnType<typeof createRoutingPolicyApplicationPorts>,
  afterPreparation: (count: number, elapsedMs: number) => Promise<void>,
) {
  const trial = new InactiveSetTrial(root);
  ports.executor = new RoutingExecutor(execFile, trial);
  const prepare = p.routingPolicy.prepare.bind(p.routingPolicy);
  const install = ports.guard.install.bind(ports.guard);
  let setsToPrepare = 0;
  const reopen = async (
    previous: NonNullable<
      Awaited<ReturnType<typeof p.routingPolicy.get>>["applied"]
    >,
    pending: NonNullable<
      Awaited<ReturnType<typeof p.routingPolicy.get>>["pending"]
    >,
  ) => {
    const oldTable = renderRoutingPolicyLinux(previous.plan).nativeClassifier;
    const targetTable = renderRoutingPolicyLinux(pending.plan).nativeClassifier;
    if (!oldTable || !targetTable) return 0;
    const namespace = await ports.namespace();
    assert.equal(previous.plan.namespaceId, namespace);
    assert.equal(pending.plan.namespaceId, namespace);
    const guard = buildRoutingGuard(pending.guardScopes, {
      protectedPaths: [],
    });
    trial.verifyGuard = () => ports.guard.verify(guard, { families: [4, 6] });
    return trial.arm(oldTable, targetTable, guard, pending.backupBasenames[0]!);
  };
  p.routingPolicy.prepare = async (...args) => {
    const pending = await prepare(...args);
    setsToPrepare = args[1] ? await reopen(args[1], pending) : 0;
    return pending;
  };
  ports.guard.install = async (...args) => {
    if (setsToPrepare) {
      const count = setsToPrepare;
      setsToPrepare = 0;
      const started = performance.now();
      await trial.stage();
      await afterPreparation(count, Math.round(performance.now() - started));
    }
    return install(...args);
  };
  return reopen;
}

async function inactiveCrashWorker(root: string) {
  assert(/^\/tmp\/wge-policy-application-[A-Za-z0-9]+$/.test(root));
  assert.equal(
    await fs.readFile(path.join(root, "owner"), "utf8"),
    "wg-easy isolated application proof\n",
  );
  const p = provider(root),
    ports = createRoutingPolicyApplicationPorts(root);
  const reduced = await injectRegions(p, ports, false);
  await reduced(true);
  inactiveTrial(root, p, ports, async () => {
    process.kill(process.pid, "SIGKILL");
  });
  await new RoutingPolicyApplication(ports, false).reconcile(p, []);
  throw new Error("Pre-guard interruption was not reached");
}

async function liveRegionalRefresh(
  p: ReturnType<typeof provider>,
  root: string,
  ports: ReturnType<typeof createRoutingPolicyApplicationPorts>,
) {
  const app = new RoutingPolicyApplication(ports, false);
  const clients = await seedRegionalGroup(p);
  const selectReduced = await injectRegions(p, ports, false);
  const endpoints: Record<string, string> = {
    member: "10.239.1.1",
    exit: "10.239.3.1",
    nonmember: "10.239.9.1",
  };
  const addresses: Record<string, string> = {};
  for (const client of clients) {
    assert(Object.hasOwn(endpoints, client.name));
    const iface = await p.interfaces.getByName(client.interfaceId);
    const defaults = await p.db.query.userConfig.findFirst({
      where: (r, { eq }) => eq(r.id, client.interfaceId),
    });
    assert.ok(defaults);
    const config = wg.generateClientConfig(
      iface,
      { ...defaults, host: endpoints[client.name]!, port: iface.port },
      {
        ...client,
        persistentKeepalive: 15,
        allowedIps:
          client.name === "exit"
            ? ["10.72.10.0/24", "10.72.11.0/24"]
            : ["0.0.0.0/0"],
      },
      { enableIpv6: false },
    );
    await fs.writeFile(path.join(root, client.name + ".conf"), config, {
      mode: 0o600,
      flag: "wx",
    });
    addresses[client.name] = client.ipv4Address;
  }
  console.log(JSON.stringify({ livePeersReady: true, root, addresses }));
  const input = createInterface({ input: process.stdin });
  let guardStart = 0;
  const timings: Record<string, number> = {};
  const install = ports.guard.install.bind(ports.guard);
  ports.guard.install = async (...args) => {
    guardStart = performance.now();
    await install(...args);
    timings.guardInstalled = Math.round(performance.now() - guardStart);
  };
  const advance = p.routingPolicy.advance.bind(p.routingPolicy);
  p.routingPolicy.advance = async (...args) => {
    const value = await advance(...args);
    timings[args[2]] = Math.round(performance.now() - guardStart);
    return value;
  };
  const remove = ports.guard.remove.bind(ports.guard);
  ports.guard.remove = async (...args) => {
    timings.beforeRelease = Math.round(performance.now() - guardStart);
    await remove(...args);
    timings.afterRelease = Math.round(performance.now() - guardStart);
  };
  const messages = input[Symbol.asyncIterator]();
  const prepared = process.env.WG_EASY_REGIONAL_INACTIVE_TRIAL === "1";
  const reopen = prepared
    ? inactiveTrial(root, p, ports, async (count, elapsedMs) => {
        console.log(
          JSON.stringify({
            inactiveReady: true,
            unreferencedSets: count,
            prepareMs: elapsedMs,
          }),
        );
        assert.equal((await messages.next()).value, "continue-prepared");
      })
    : null;
  for await (const action of messages) {
    if (action === "interrupt-prepared" && reopen) {
      const prior = (await p.routingPolicy.get()).applied!;
      if(!persistedRegions) await p.db.transaction((tx) => bumpDesiredRevision(tx, []));
      const child = spawn(
        process.execPath,
        [fileURLToPath(import.meta.url), "--inactive-crash-worker", root],
        { stdio: ["ignore", "inherit", "inherit"], env: process.env },
      );
      const signal = await new Promise<string | null>((resolve, reject) => {
        child.once("error", reject);
        child.once("exit", (_, value) => resolve(value));
      });
      assert.equal(signal, "SIGKILL");
      const interrupted = await p.routingPolicy.get();
      assert.equal(interrupted.pending?.stage, "prepared");
      assert.equal(interrupted.applied?.fingerprint, prior.fingerprint);
      assert((await reopen(interrupted.applied!, interrupted.pending!)) > 0);
      console.log(JSON.stringify({ inactiveBeforeRecovery: true }));
      assert.equal((await messages.next()).value, "recover-prepared");
      await new RoutingPolicyApplication(ports, false).recover(p);
      const restored = await p.routingPolicy.get();
      assert.equal(restored.pending, null);
      assert.equal(restored.applied?.fingerprint, prior.fingerprint);
      await ports.executor.verify(renderRoutingPolicyLinux(prior.plan), null);
      console.log(
        JSON.stringify({
          inactiveCrashRecovery: "PASS",
          priorFingerprintVerified: true,
        }),
      );
      continue;
    }

    if (action === "finish") return;
    assert(["baseline", "withdraw", "restore"].includes(action));
    for (const key of Object.keys(timings)) delete timings[key];
    await selectReduced(action === "withdraw");
    if(!persistedRegions) await p.db.transaction((tx) => bumpDesiredRevision(tx, []));
    const start = performance.now();
    const result = await app.reconcile(p, []);
    assert.equal(result.runtime.status, "applied");
    const state = await p.routingPolicy.get();
    assert.equal(state.pending, null);
    assert.equal(
      state.applied!.plan.groups[0]!.selectedExitClientId,
      clients.find((c) => c.name === "exit")!.id,
    );
    console.log(
      JSON.stringify({
        liveAction: action,
        stageTimesFromGuardStartMs: timings,
        verifiedMs: Math.round(performance.now() - start),
        exitHealthInput: "kernel-handshake",
      }),
    );
  }
  throw new Error("Live traffic controller closed before verification");
}

async function regionalRecovery(
  p: ReturnType<typeof provider>,
  root: string,
  ports: ReturnType<typeof createRoutingPolicyApplicationPorts>,
) {
  const app = new RoutingPolicyApplication(ports, false),
    previous = (await p.routingPolicy.get()).applied!;
  checkpoint("regional-seed-group");
  const clients = await seedRegionalGroup(p);
  const reduceAX = await injectRegions(p, ports);
  for (const fault of ["batch", "classifier"]) {
    checkpoint("regional-interrupt-" + fault);
    const child = spawn(
      process.execPath,
      [fileURLToPath(import.meta.url), "--regional-worker", root, fault],
      { stdio: ["ignore", "inherit", "inherit"], env: process.env },
    );
    const signal = await new Promise<string | null>((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (_, signal) => resolve(signal));
    });
    assert.equal(signal, "SIGKILL");
    const interrupted = await p.routingPolicy.get();
    assert.ok(interrupted.pending?.guardScopes.length);
    assert.equal(interrupted.applied?.fingerprint, previous.fingerprint);
    await ports.guard.verify(
      buildRoutingGuard(interrupted.pending.guardScopes, {
        protectedPaths: [],
      }),
    );
    const observed = await ports.executor.observe();
    if (fault === "batch")
      assert.equal(
        observed.routes.filter((r) => r.protocol === 186).length,
        17,
      );
    await new RoutingPolicyApplication(ports, false).recover(p);
    const restored = await p.routingPolicy.get();
    assert.equal(restored.pending, null);
    assert.equal(restored.applied?.fingerprint, previous.fingerprint);
    await ports.executor.verify(renderRoutingPolicyLinux(previous.plan), null);
  }
  checkpoint("regional-full-reconcile");
  const result = await app.reconcile(p, []);
  assert.equal(result.runtime.status, "applied");
  const verified = await p.routingPolicy.get();
  assert.equal(verified.pending, null);
  assert.equal(verified.applied?.plan.regionalVersions?.length, 2);
  await ports.executor.verify(
    renderRoutingPolicyLinux(verified.applied!.plan),
    null,
  );
  assert.equal(
    verified.applied!.plan.groups[0]!.selectedExitClientId,
    clients.find((c) => c.interfaceId === "awg1")!.id,
  );
  const deniedPorts = {
    ...ports,
    executor: new RoutingExecutor(async (binary, args = [], options) => {
      if (binary === "nft") throw new Error("test observer unavailable");
      return execFile(binary, args, options);
    }),
  };
  await assert.rejects(
    () => new RoutingPolicyApplication(deniedPorts, false).reconcile(p, []),
    RegionalControlUnavailableError,
  );
  const degraded = await p.routingPolicy.get();
  assert.equal(degraded.runtime.status, "degraded");
  assert.equal(degraded.applied?.fingerprint, verified.applied?.fingerprint);
  assert.equal(degraded.pending, null);
  assert.equal(
    (await p.db.query.routingGroupRuntimeState.findFirst())?.status,
    "degraded",
  );
  await ports.executor.verify(
    renderRoutingPolicyLinux(verified.applied!.plan),
    null,
  );
  const known = renderRoutingPolicyLinux(verified.applied!.plan);
  await new NativeRouting().replace(
    "wg_easy_regions",
    null,
    [known.nativeClassifier!],
    false,
  );
  let repairGuardSeen = false;
  const originalInstall = ports.guard.install.bind(ports.guard);
  ports.guard.install = async (...args) => {
    const state = await p.routingPolicy.get();
    assert.equal(state.runtime.status, "degraded");
    assert.equal(state.applied?.fingerprint, verified.applied!.fingerprint);
    assert.equal(state.pending?.repairMissingClassifier, true);
    assert.equal(
      (await p.db.query.routingGroupRuntimeState.findFirst())?.reason,
      "regional_classifier_missing",
    );
    assert.ok(
      args[0].scopes.some((s) => s.region && s.region.additional.length > 1000),
    );
    repairGuardSeen = true;
    await originalInstall(...args);
  };
  assert.equal((await app.reconcile(p, [])).runtime.status, "applied");
  assert.ok(repairGuardSeen);
  await ports.executor.verify(known, null);
  ports.guard.install = originalInstall;
  console.log(
    JSON.stringify({
      classifierRemoval: "guarded repair verified",
      deniedControl: "degraded",
      retainedAppliedFingerprint: true,
    }),
  );
  const install = ports.guard.install.bind(ports.guard),
    remove = ports.guard.remove.bind(ports.guard);
  let installedAt = 0,
    guardedMs = 0;
  ports.guard.install = async (...args) => {
    installedAt = performance.now();
    await install(...args);
  };
  ports.guard.remove = async (...args) => {
    await remove(...args);
    guardedMs = performance.now() - installedAt;
  };
  for (const small of [true, false, true, false]) {
    await reduceAX(small);
    if(!persistedRegions) await p.db.transaction((tx) => bumpDesiredRevision(tx, []));
    const started = performance.now();
    assert.equal((await app.reconcile(p, [])).runtime.status, "applied");
    console.log(
      JSON.stringify({
        applicationRefresh: small ? "withdraw-one" : "restore-one",
        guardedMs: Math.round(guardedMs),
        verifiedMs: Math.round(performance.now() - started),
        backend:
          process.env.AWG_FORCE_USERSPACE === "true" ? "userspace" : "kernel",
        exitHealthInput: "synthetic",
      }),
    );
  }
  console.log(
    JSON.stringify({
      regionalRecovery: "PASS",
      faults: ["17-route-batch", "after-native-activation"],
      appliedRevision: verified.applied!.revision,
      integrity: (await p.store.raw.execute("PRAGMA integrity_check")).rows[0]
        ?.integrity_check,
    }),
  );
}

async function main() {
  const root = await fs.mkdtemp("/tmp/wge-policy-application-"),
    p = provider(root),
    ports = createRoutingPolicyApplicationPorts(root),
    app = new RoutingPolicyApplication(ports, false);
  await fs.writeFile(
    path.join(root, "owner"),
    "wg-easy isolated application proof\n",
    { mode: 0o600 },
  );
  const index = async (id: string) =>
    JSON.parse(await run("ip", ["-j", "link", "show", "dev", id]))[0].ifindex;
  try {
    await p.store.migrate({
      migrationsFolder: "/app/server/database/migrations",
    });
    await p.db
      .insert(schema.user)
      .values({
        id: 1,
        username: "lab",
        password: "fixture",
        email: "lab@example.test",
        name: "Lab",
        role: 1,
        enabled: true,
        totpVerified: false,
      })
      .execute();
    const privateKey = key();
    await p.db
      .update(schema.wgInterface)
      .set({
        privateKey,
        publicKey: deriveClientPublicKey(privateKey),
        ipv4Cidr: "10.72.10.0/24",
        ipv6Cidr: null,
        awgParametersEnabled: false,
        defaultConfigFormat: "wireguard",
      })
      .execute();
    const [iface, defaults, hooks] = await Promise.all([
        p.db.query.wgInterface.findFirst(),
        p.db.query.userConfig.findFirst(),
        p.db.query.hooks.findFirst(),
      ]),
      awgKey = key();
    await p.db.transaction(async (tx) => {
      await tx
        .insert(schema.wgInterface)
        .values({
          ...iface!,
          name: "awg1",
          ipv4Cidr: "10.72.11.0/24",
          port: 62002,
          privateKey: awgKey,
          publicKey: deriveClientPublicKey(awgKey),
          defaultConfigFormat: "amneziawg",
          awgParametersEnabled: true,
          jC: 4,
          jMin: 40,
          jMax: 70,
          h1: "10",
          h2: "20",
          h3: "30",
          h4: "40",
        })
        .execute();
      await tx
        .insert(schema.userConfig)
        .values({ ...defaults!, id: "awg1" })
        .execute();
      await tx
        .insert(schema.hooks)
        .values({ ...hooks!, id: "awg1" })
        .execute();
      await tx
        .insert(schema.interfaceRuntimeState)
        .values({ interfaceId: "awg1" })
        .execute();
      await tx
        .update(schema.hooks)
        .set({ preUp: "", postUp: "", preDown: "", postDown: "" })
        .execute();
    });
    await p.clients.create({ name: "member", interfaceId: "wg0" });
    await p.clients.create({ name: "exit", interfaceId: "awg1" });
    if (process.argv[2] === "--regional-live")
      await p.clients.create({ name: "nonmember", interfaceId: "wg0" });
    if (["--regional", "--regional-live"].includes(process.argv[2] ?? "")) {
      const exit = (await p.clients.getAll()).find(
        (c) => c.interfaceId === "awg1",
      )!;
      await p.clients.update(exit.id, {
        ...ClientUpdateSchema.parse(exit),
        persistentKeepalive: 15,
      });
    }
    let g = await p.routingGeneration.readPrivateDesiredGeneration();
    const prepared = prepareDesiredRoutingConfigurations(g, new Map(), false),
      up = new Set(["wg0", "awg1"]);
    assert.equal(prepared.failures.size, 0);
    checkpoint("real-v1-baseline");
    for (const [id, config] of prepared.configurations) {
      await fs.writeFile(path.join(root, `${id}.conf`), config!, {
        mode: 0o600,
      });
      await ports.devices.up(id, config!);
      await p.runtime.markInterfaceApplied(id, true);
    }
    await firewall.rebuildAllRules(
      g.interfaces.map((iface) => ({
        wgInterface: iface,
        observedUp: true,
        clients: g.clients.filter((c) => c.interfaceId === iface.name),
        userConfig: {
          defaultAllowedIps: g.defaults.find((d) => d.id === iface.name)!
            .defaultAllowedIps,
        },
      })),
      false,
    );
    const target = specializePrivateRoutingGeneration(g, prepared, {
      upInterfaceIds: up,
      hooksAppliedInterfaceIds: up,
      selectedExitClientIds: new Map(),
      namespaceId: await ports.namespace(),
      enableIpv6: false,
    });
    const bootstrapPlan = buildRoutingPlan(
      buildPolicyBootstrapBaseline(g.snapshot, target.record),
    );
    if (process.env.WG_EASY_TEST_UNINSTALLED_BOOTSTRAP === "1") {
      assert.equal(bootstrapPlan.routes.length, 0);
      assert.equal(bootstrapPlan.policyRules.length, 0);
      assert.deepEqual((await ports.executor.observe()).chains, []);
    } else {
      await ports.executor.apply(bootstrapPlan);
    }
    await p.runtime.markGlobalApplied(g.policy.runtime.desiredRevision);
    checkpoint("real-promotion");
    await app.promote(p);
    assert.equal((await p.routingPolicy.get()).version, 2);
    if (process.argv[2] === "--regional-live") {
      await liveRegionalRefresh(p, root, ports);
      return;
    }
    if (process.argv[2] === "--regional") {
      await regionalRecovery(p, root, ports);
      return;
    }
    const healthyIndex = await index("awg1");
    checkpoint("controlled-stop-sigkill");
    const child = spawn(
      process.execPath,
      [fileURLToPath(import.meta.url), "--worker", root],
      { stdio: ["ignore", "ignore", "ignore"], env: process.env },
    );
    const signal = await new Promise<string | null>((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (_code, signal) => resolve(signal));
    });
    assert.equal(signal, "SIGKILL");
    assert.ok(
      (
        await p.routingPolicy.get()
      ).pending?.withdrawal?.stopInterfaceIds?.includes("wg0"),
    );
    const fresh = new RoutingPolicyApplication(ports, false);
    await fresh.recover(p);
    assert.equal(await ports.devices.observe("wg0"), null);
    assert.equal(await index("awg1"), healthyIndex);
    assert.equal((await p.routingPolicy.get()).pending, null);
    checkpoint("failed-start-down-rollback");
    const start = ports.devices.up.bind(ports.devices);
    let fail = true;
    ports.devices.up = async (id, config) => {
      if (id === "wg0" && fail) {
        fail = false;
        throw new Error("injected start failure");
      }
      await start(id, config);
    };
    assert.equal((await fresh.reconcile(p, [])).runtime.status, "degraded");
    assert.equal(await ports.devices.observe("wg0"), null);
    assert.equal(await index("awg1"), healthyIndex);
    assert.equal((await fresh.reconcile(p, [])).runtime.status, "applied");
    checkpoint("real-credential-sync");
    const member = (await p.clients.getAll()).find(
      (c) => c.interfaceId === "wg0",
    )!;
    await p.clients.update(member.id, {
      ...ClientUpdateSchema.parse(member),
      privateKey: key(),
      preSharedKey: null,
    });
    assert.equal((await fresh.reconcile(p, [])).runtime.status, "applied");
    assert.equal(await index("awg1"), healthyIndex);
    checkpoint("same-identity-psk-rollback");
    const currentMember = (await p.clients.get(member.id))!,
      beforePsk = await p.routingPolicy.get(),
      oldPrivateBytes = await fs.readFile(path.join(root, "wg0.conf"), "utf8"),
      sync = ports.devices.sync.bind(ports.devices);
    let interruptSync = true;
    ports.devices.sync = async (id, config) => {
      await sync(id, config);
      if (id === "wg0" && interruptSync) {
        interruptSync = false;
        throw new Error("injected post-sync interruption");
      }
    };
    await p.clients.update(member.id, {
      ...ClientUpdateSchema.parse(currentMember),
      preSharedKey: key(),
    });
    await assert.rejects(
      () => fresh.reconcile(p, []),
      (error: { code?: string }) =>
        error.code === "desired_generation_restored",
    );
    assert.equal((await p.routingPolicy.get()).pending, null);
    assert.ok(
      (await p.routingPolicy.get()).applied!.fingerprint ===
        beforePsk.applied!.fingerprint,
    );
    assert.ok(
      (await fs.readFile(path.join(root, "wg0.conf"), "utf8")) ===
        oldPrivateBytes,
    );
    assert.equal((await fresh.reconcile(p, [])).runtime.status, "applied");
    checkpoint("controlled-shutdown-and-restart");
    await fresh.reconcile(p, [], true);
    assert.equal(await ports.devices.observe("wg0"), null);
    assert.equal(await ports.devices.observe("awg1"), null);
    assert.equal(
      (await new RoutingPolicyApplication(ports, false).reconcile(p, []))
        .runtime.status,
      "applied",
    );
    g = await p.routingGeneration.readPrivateDesiredGeneration();
    assert.equal(g.policy.pending, null);
    assert.equal(
      g.policy.runtime.appliedRevision,
      g.policy.runtime.desiredRevision,
    );
    await ports.guard.verify(null, { families: [4, 6] });
    checkpoint("pending-recovery-in-new-namespace");
    const interrupted = spawn(
      process.execPath,
      [fileURLToPath(import.meta.url), "--worker", root],
      {
        stdio: ["ignore", "ignore", "ignore"],
        env: process.env,
      },
    );
    const interruptedSignal = await new Promise<string | null>(
      (resolve, reject) => {
        interrupted.once("error", reject);
        interrupted.once("exit", (_code, signal) => resolve(signal));
      },
    );
    assert.equal(interruptedSignal, "SIGKILL");
    const oldPending = (await p.routingPolicy.get()).pending!;
    assert.ok(oldPending.withdrawal);
    // A replacement container retires the old namespace and userspace daemons.
    // Named netns share this fixture's filesystem, including AWG socket paths;
    // retire its old devices explicitly before entering the replacement netns.
    for (const id of ["wg0", "awg1"])
      await ports.devices.down(
        id,
        await fs.readFile(path.join(root, `${id}.conf`), "utf8"),
      );
    const namespaceName = `wpa${process.pid}`;
    await run("ip", ["netns", "add", namespaceName]);
    try {
      await run("ip", ["-n", namespaceName, "link", "set", "lo", "up"]);
      await run("ip", [
        "netns",
        "exec",
        namespaceName,
        process.execPath,
        fileURLToPath(import.meta.url),
        "--cold-worker",
        root,
      ]);
      assert.equal((await p.routingPolicy.get()).pending, null);
    } finally {
      await run("ip", ["netns", "delete", namespaceName]);
    }
    // Only this fixture's exact old namespace manifest is removed on teardown.
    await ports.guard.remove(
      buildRoutingGuard(oldPending.guardScopes, { protectedPaths: [] }),
    );
    console.log(
      JSON.stringify({
        applicationServiceProof: "PASS",
        promotion: true,
        controlledStopSigkill: true,
        failedStartRestoredDown: true,
        unaffectedObfuscatedDevice: true,
        credentialReplacementAndPskClear: true,
        sameIdentityPskRollback: true,
        shutdownRestart: true,
        coldPendingNamespaceRecovery: true,
        databaseIntegrity:
          (await p.store.raw.execute("PRAGMA integrity_check")).rows[0]
            ?.integrity_check === "ok",
        backend:
          process.env.AWG_FORCE_USERSPACE === "true"
            ? "pinned-userspace"
            : "kernel",
        componentOnly: true,
      }),
    );
  } finally {
    for (const id of ["wg0", "awg1"]) {
      const config = await fs
        .readFile(path.join(root, `${id}.conf`), "utf8")
        .catch(() => null);
      if (config) await ports.devices.down(id, config).catch(() => {});
    }
    await p.store.close();
    await fs.rm(root, { recursive: true, force: true });
  }
}
try {
  if (process.argv[2] === "--inactive-crash-worker")
    await inactiveCrashWorker(process.argv[3]!);
  else if (process.argv[2] === "--regional-worker")
    await regionalWorker(process.argv[3]!, process.argv[4]!);
  else if (process.argv[2] === "--worker") await worker(process.argv[3]!);
  else if (process.argv[2] === "--cold-worker")
    await coldWorker(process.argv[3]!);
  else await main();
} catch (error) {
  const code = (error as { code?: unknown }).code;
  console.error(
    JSON.stringify({
      applicationServiceProof: "FAIL",
      stage,
      locations:
        error instanceof Error
          ? [
              ...(error.stack ?? "").matchAll(
                /regional-application-probe\.mjs:(\d+):(\d+)/g,
              ),
            ]
              .slice(0, 4)
              .map((m) => [Number(m[1]), Number(m[2])])
          : [],
      code:
        typeof code === "string" && /^[a-z_]+$/.test(code)
          ? code
          : "probe_failed",
    }),
  );
  process.exitCode = 1;
}
