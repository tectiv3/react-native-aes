import React, { useEffect, useState } from 'react';
import {
  Platform,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TurboModuleRegistry,
  View,
} from 'react-native';
import {
  SafeAreaProvider,
  useSafeAreaInsets,
} from 'react-native-safe-area-context';
import Aes from 'react-native-aes-crypto';
import libPackage from '../../package.json';
import { toApiArgs } from '../../test/vectors/api-args';
import vectors from '../../test/vectors/vectors.json';

// Runs every check in test/vectors/vectors.json twice: through the validated JS API and straight against the
// native module (bypassing JS validation), so both layers are held to the same expectations on device. Then
// round-trips a few multi-megabyte inputs through each layer and checks how calls are scheduled.

type Expectation = { resolve: string } | { reject: true } | { match: string };
type Check = {
  group: string;
  name: string;
  call: string;
  args: unknown[];
  expect: Expectation;
  nativeError?: { code: string; message: string };
};
type Outcome =
  | { kind: 'resolve'; value: unknown }
  | { kind: 'reject'; code?: string; message: string };
type Verdict = { pass: boolean; detail: string };
type Result = { check: Check; js: Verdict; native: Verdict };
type Callable = Record<string, (...args: unknown[]) => Promise<unknown>>;

const TIMEOUT_MS = 60000;
const checks = (vectors as { checks: Check[] }).checks;
const nativeModule = TurboModuleRegistry.get(
  'Aes',
) as unknown as Callable | null;

async function withTimeout<T>(work: () => Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`timeout after ${TIMEOUT_MS}ms`)),
      TIMEOUT_MS,
    );
  });
  try {
    return await Promise.race([Promise.resolve().then(work), timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function invoke(
  target: Callable | null,
  check: Check,
  api: boolean,
): Promise<Outcome> {
  try {
    if (!target) throw new Error('native module not found');
    const fn = target[check.call];
    if (!fn) throw new Error(`no function ${check.call}`);
    const args = api ? toApiArgs(check.call, check.args) : check.args;
    const value = await withTimeout(() => fn(...args));
    return { kind: 'resolve', value };
  } catch (e) {
    const code = (e as { code?: unknown })?.code;
    return {
      kind: 'reject',
      code: typeof code === 'string' ? code : undefined,
      message: e instanceof Error ? e.message : String(e),
    };
  }
}

// #35: v3 failed above about 20 MB ("Malformed calls from JS"). 30 UTF-8 bytes x 800,000 = 24 MB.
const KEY = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
const IV = '0f0e0d0c0b0a09080706050403020100';
const GCM_IV = '0b0a09080706050403020100';
const BIG_TEXT = 'The quick brown fox é中🙂 '.repeat(800000);
const BIG_BINARY = 'AAECAwQF'.repeat(4000000);
const largeCases: {
  name: string;
  data: string;
  encrypt: string;
  decrypt: string;
  args: string[];
}[] = [
  {
    name: '24 MB text cbc (#35)',
    data: BIG_TEXT,
    encrypt: 'encrypt',
    decrypt: 'decrypt',
    args: [KEY, IV, 'aes-256-cbc', 'utf8'],
  },
  {
    name: '24 MB binary ctr (#35)',
    data: BIG_BINARY,
    encrypt: 'encrypt',
    decrypt: 'decrypt',
    args: [KEY, IV, 'aes-256-ctr', 'base64'],
  },
  {
    name: '24 MB text gcm (#35)',
    data: BIG_TEXT,
    encrypt: 'encryptGcm',
    decrypt: 'decryptGcm',
    args: [KEY, GCM_IV, 'aad', 'utf8'],
  },
];

async function roundTrip(
  target: Callable | null,
  c: (typeof largeCases)[number],
  api: boolean,
): Promise<Verdict> {
  const started = Date.now();
  const encrypted = await invoke(
    target,
    {
      group: 'large',
      name: c.name,
      call: c.encrypt,
      args: [c.data, ...c.args],
      expect: { reject: true },
    },
    api,
  );
  if (encrypted.kind === 'reject')
    return { pass: false, detail: `encrypt: ${encrypted.message}` };
  const decrypted = await invoke(
    target,
    {
      group: 'large',
      name: c.name,
      call: c.decrypt,
      args: [encrypted.value, ...c.args],
      expect: { reject: true },
    },
    api,
  );
  if (decrypted.kind === 'reject')
    return { pass: false, detail: `decrypt: ${decrypted.message}` };
  const pass = decrypted.value === c.data;
  return {
    pass,
    detail: pass ? `${Date.now() - started} ms` : 'round trip changed the data',
  };
}

// Scheduling happens in native code, so jest can't observe it.
async function resultsArriveInCallOrder(): Promise<Verdict> {
  const big = 'a'.repeat(100 * 1024);
  const resolved: number[] = [];
  await Promise.all(
    Array.from({ length: 200 }, async (_, i) => {
      await Aes.encryptGcm(i % 2 ? big : 'a', KEY, GCM_IV);
      resolved.push(i);
    }),
  );
  const misplaced = resolved.findIndex((call, position) => call !== position);
  return {
    pass: misplaced === -1,
    detail:
      misplaced === -1
        ? `${resolved.length} in order`
        : `call ${resolved[misplaced]} resolved at position ${misplaced}`,
  };
}

async function pbkdf2DoesNotBlock(): Promise<Verdict> {
  const settled: string[] = [];
  await Promise.all([
    Aes.pbkdf2('p', 's', 2_000_000, 256, 'sha512').then(() =>
      settled.push('pbkdf2'),
    ),
    Aes.encrypt('data', KEY, IV, 'aes-256-cbc').then(() =>
      settled.push('encrypt'),
    ),
  ]);
  return {
    pass: settled[0] === 'encrypt',
    detail: `${settled[0]} settled first`,
  };
}

async function pbkdf2Time(): Promise<Verdict> {
  const started = Date.now();
  await Aes.pbkdf2('p', 's', 220_000, 256, 'sha512');
  return { pass: true, detail: `${Date.now() - started} ms` };
}

const orderCases: {
  name: string;
  call: string;
  run: () => Promise<Verdict>;
  informational?: boolean;
}[] = [
  {
    name: 'results in call order',
    call: 'encryptGcm',
    run: resultsArriveInCallOrder,
  },
  {
    name: 'pbkdf2 does not block',
    call: 'encrypt',
    run: pbkdf2DoesNotBlock,
  },
  {
    name: 'pbkdf2 220k sha512 time',
    call: 'pbkdf2',
    run: pbkdf2Time,
    informational: true,
  },
];

async function orderCheck(c: (typeof orderCases)[number]): Promise<Verdict> {
  try {
    return await withTimeout(c.run);
  } catch (e) {
    return {
      pass: c.informational === true,
      detail: e instanceof Error ? e.message : String(e),
    };
  }
}

const short = (v: unknown) => {
  const s = JSON.stringify(v) ?? String(v);
  return s.length > 22 ? `${s.slice(0, 19)}...` : s;
};

function evaluate(
  expect: Expectation,
  outcome: Outcome,
  nativeError?: Check['nativeError'],
): Verdict {
  if ('reject' in expect) {
    if (outcome.kind !== 'reject') {
      return { pass: false, detail: `got ${short(outcome.value)}` };
    }
    if (
      nativeError &&
      (outcome.code !== nativeError.code ||
        outcome.message !== nativeError.message)
    ) {
      return {
        pass: false,
        detail: `wrong error ${outcome.code}: ${outcome.message}`,
      };
    }
    return {
      pass: true,
      detail: `${outcome.code ?? 'rejected'}: ${outcome.message}`,
    };
  }
  if (outcome.kind === 'reject') {
    return { pass: false, detail: `rejected: ${outcome.message}` };
  }
  if ('resolve' in expect) {
    const pass = outcome.value === expect.resolve;
    return {
      pass,
      detail: pass
        ? short(outcome.value)
        : `got ${short(outcome.value)} want ${short(expect.resolve)}`,
    };
  }
  const pass =
    typeof outcome.value === 'string' &&
    new RegExp(expect.match).test(outcome.value);
  return { pass, detail: short(outcome.value) };
}

function archLabel() {
  const g = globalThis as {
    RN$Bridgeless?: boolean;
    nativeFabricUIManager?: unknown;
  };
  if (g.RN$Bridgeless === true) return 'new arch, bridgeless';
  if (g.nativeFabricUIManager) return 'new arch, bridge';
  return 'old arch (bridge)';
}

function Badge({ v, label }: { v: Verdict; label: string }) {
  return (
    <Text
      style={[
        styles.badge,
        { backgroundColor: v.pass ? '#0a7d2c' : '#c62828' },
      ]}
    >
      {label}
    </Text>
  );
}

function Screen() {
  const insets = useSafeAreaInsets();
  const [results, setResults] = useState<Result[] | null>(null);

  useEffect(() => {
    (async () => {
      const out: Result[] = [];
      for (const check of checks) {
        const js = evaluate(
          check.expect,
          await invoke(Aes as unknown as Callable, check, true),
        );
        const native = evaluate(
          check.expect,
          await invoke(nativeModule, check, false),
          check.nativeError,
        );
        out.push({ check, js, native });
      }
      for (const c of largeCases) {
        out.push({
          check: {
            group: 'large',
            name: c.name,
            call: c.encrypt,
            args: [],
            expect: { reject: true },
          },
          js: await roundTrip(Aes as unknown as Callable, c, true),
          native: await roundTrip(nativeModule, c, false),
        });
      }
      for (const c of orderCases) {
        const verdict = await orderCheck(c);
        out.push({
          check: {
            group: 'order',
            name: c.name,
            call: c.call,
            args: [],
            expect: { reject: true },
          },
          js: verdict,
          native: verdict,
        });
      }
      setResults(out);
      const failed = out
        .filter(r => !r.js.pass || !r.native.pass)
        .map(
          r => `${r.check.name}: js=${r.js.detail} native=${r.native.detail}`,
        );
      console.log(
        `AESEXAMPLE ${JSON.stringify({ total: out.length, failed })}`,
      );
    })();
  }, []);

  const rn = Platform.constants.reactNativeVersion;
  const jsPass = results?.filter(r => r.js.pass).length ?? 0;
  const nativePass = results?.filter(r => r.native.pass).length ?? 0;
  const allPass =
    results !== null &&
    jsPass === results.length &&
    nativePass === results.length;
  const failedFirst =
    results &&
    [...results].sort(
      (a, b) =>
        Number(a.js.pass && a.native.pass) - Number(b.js.pass && b.native.pass),
    );

  return (
    <View
      style={[
        styles.root,
        { paddingTop: insets.top + 4, paddingBottom: insets.bottom },
      ]}
    >
      <StatusBar barStyle="dark-content" />
      <Text style={styles.title}>
        react-native-aes-crypto {libPackage.version} · {Platform.OS}{' '}
        {String(Platform.Version)}
      </Text>
      <Text style={styles.sub}>
        RN {rn.major}.{rn.minor}.{rn.patch} · {archLabel()}
      </Text>
      <Text
        testID="summary"
        style={[
          styles.summary,
          {
            color: results === null ? '#555' : allPass ? '#0a7d2c' : '#c62828',
          },
        ]}
      >
        {results === null
          ? 'running...'
          : `JS API ${jsPass}/${results.length} · native ${nativePass}/${
              results.length
            }${allPass ? ' PASS' : ' FAIL'}`}
      </Text>
      <ScrollView>
        {failedFirst?.map(r => (
          <View key={r.check.name} style={styles.row}>
            <Badge v={r.js} label="JS" />
            <Badge v={r.native} label="NAT" />
            <Text style={styles.group}>{r.check.group}</Text>
            <Text style={styles.name} numberOfLines={1}>
              {r.check.name}
            </Text>
            <Text style={styles.detail} numberOfLines={1}>
              {r.check.group === 'large'
                ? `JS ${r.js.detail} · native ${r.native.detail}`
                : r.js.pass
                  ? r.native.detail
                  : r.js.detail}
            </Text>
          </View>
        ))}
      </ScrollView>
    </View>
  );
}

export default function AesChecks() {
  return (
    <SafeAreaProvider>
      <Screen />
    </SafeAreaProvider>
  );
}

const mono = Platform.select({ ios: 'Menlo', default: 'monospace' });

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#fff', paddingHorizontal: 6 },
  title: { fontSize: 14, fontWeight: '700', color: '#111' },
  sub: { fontSize: 12, color: '#444' },
  summary: { fontSize: 16, fontWeight: '800', marginVertical: 3 },
  row: { flexDirection: 'row', alignItems: 'center', height: 15 },
  badge: {
    color: '#fff',
    fontSize: 8,
    fontWeight: '700',
    width: 22,
    textAlign: 'center',
    marginRight: 2,
    overflow: 'hidden',
  },
  group: { fontSize: 8.5, color: '#666', width: 34, marginLeft: 2 },
  name: { fontSize: 9.5, color: '#111', width: 150 },
  detail: { fontSize: 8.5, color: '#555', flex: 1, fontFamily: mono },
});
