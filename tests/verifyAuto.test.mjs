import test from 'node:test';
import assert from 'node:assert/strict';
import { runWithRequestContext } from 'adminforth';
import TwoFactorsAuthPlugin from '../dist/index.js';
import { MfaRequestContext } from '../dist/services/mfaRequestContext.js';

const user = { pk: 'user-1' };

function fakePlugin({ verifyResult, delivered }) {
  const published = [];
  const plugin = Object.assign(Object.create(TwoFactorsAuthPlugin.prototype), {
    pending: new Map(),
    mfaRequestContext: new MfaRequestContext(),
    verify: async () => verifyResult,
    adminforth: {
      auth: { issueJWT: () => 'jwt' },
      websocket: { publish: async (topic) => { published.push(topic); return delivered; } },
    },
  });
  return { plugin, published };
}

const inTab = (fn) => runWithRequestContext({ websocketClientId: 'tab-1' }, fn);

test('verifyAuto fails fast when no browser tab received the prompt', { timeout: 1000 }, async () => {
  const { plugin } = fakePlugin({ verifyResult: { error: 'Required', code: 'TWO_FACTOR_REQUIRED' }, delivered: 0 });

  const result = await inTab(() => plugin.verifyAuto(user));

  assert.equal(result.ok, false);
  assert.equal(result.code, 'VERIFICATION_DELIVERY_FAILED');
});

test('verifyAuto does not prompt users who do not need 2FA', async () => {
  const { plugin, published } = fakePlugin({ verifyResult: { ok: true }, delivered: 1 });

  assert.deepEqual(await inTab(() => plugin.verifyAuto(user)), { ok: true });
  assert.deepEqual(published, []);
});

test('verifyAuto keeps waiting for the tab on an older core whose publish resolves nothing', { timeout: 1000 }, async () => {
  const { plugin } = fakePlugin({ verifyResult: { error: 'Required', code: 'TWO_FACTOR_REQUIRED' }, delivered: undefined });

  const pending = inTab(() => plugin.verifyAuto(user));
  await new Promise(setImmediate);
  plugin.resolveResponse('jwt', { ok: true });

  assert.deepEqual(await pending, { ok: true });
});

// the passkey challenge is single use, as in PasskeyService
function passkeyPlugin() {
  const usedChallenges = new Set();
  const plugin = Object.assign(Object.create(TwoFactorsAuthPlugin.prototype), {
    mfaRequestContext: new MfaRequestContext(),
    ctx: {
      options: {},
      passkeyService: {
        validateLoginChallengeCookie: async ([{ value }]) => {
          if (usedChallenges.has(value)) return { ok: false, error: 'Invalid passkey' };
          usedChallenges.add(value);
          return { ok: true, decodedPasskeysCookies: { challenge: value } };
        },
        verifyPasskeyResponse: async ({ response }, userPk) => (
          response === `signed by ${userPk}` ? { ok: true, passkeyConfirmed: true } : { ok: false }
        ),
      },
    },
  });
  return plugin;
}

const passkey = () => ({ mode: 'passkey', result: { response: 'signed by user-1', origin: 'https://admin.example' } });

test('verify in an action accepts the passkey which verifyAuto checked for the same request', { timeout: 1000 }, async () => {
  const plugin = passkeyPlugin();
  const extra = { cookies: [{ key: 'challenge', value: 'one' }] };
  const verify = (confirmation, adminUser = user) => plugin.verify(confirmation, { adminUser, userPk: adminUser.pk, extra });

  await plugin.withVerificationContext(passkey(), extra, async () => {
    await plugin.verifyAuto(user);
    assert.deepEqual(await verify(passkey()), { ok: true });
    assert.equal((await verify({ ...passkey(), result: { response: 'other' } })).code, 'TWO_FACTOR_INVALID');
    assert.equal((await verify(passkey(), { pk: 'user-2' })).code, 'TWO_FACTOR_INVALID');
    assert.equal((await verify(undefined)).code, 'TWO_FACTOR_REQUIRED');
  });
  assert.equal((await verify(passkey())).code, 'TWO_FACTOR_INVALID');
});
