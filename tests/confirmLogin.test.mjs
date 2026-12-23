import test from 'node:test';
import assert from 'node:assert/strict';
import { createTwoFaHandlers } from '../dist/handlers/createTwoFaHandlers.js';

// a login which started when the user had no secret, so its token carries a new one and may skip the setup
function confirmSetup(storedSecret, body) {
  const saved = [];
  const signedIn = [];
  const response = { setStatus() {} };
  const handlers = createTwoFaHandlers({
    options: {},
    checkPasskeyLoginRateLimit: async () => true,
    userRepository: { getSecret: (user) => user.secret },
    cookieService: {
      getTotpTemporary: () => 'jwt',
      verifyTotpTemporary: async () => ({ pk: 'user-1', newSecret: 'NEW', userCanSkipSetup: true, dbUser: { secret: storedSecret } }),
      removeTotpTemporary() {},
      setAuthCookie: async ({ pk }) => signedIn.push(pk),
    },
    totpService: {
      verifySecret: (secret, code) => code === `code of ${secret}`,
      verifyUserCode: async (pk, code) => code === `code of ${storedSecret}` ? { ok: true } : { error: 'Wrong code' },
      saveSecret: async (pk, secret) => saved.push(secret),
    },
  });
  return handlers.confirmLogin({ body, response, cookies: [], headers: {} }).then(() => ({ saved, signedIn }));
}

test('2FA setup saves the new secret or skips while the user has none', async () => {
  assert.deepEqual(await confirmSetup(null, { code: 'code of NEW' }), { saved: ['NEW'], signedIn: ['user-1'] });
  assert.deepEqual(await confirmSetup(null, { skip: true }), { saved: [], signedIn: ['user-1'] });
  assert.deepEqual(await confirmSetup(null, { code: 'wrong' }), { saved: [], signedIn: [] });
});

test('2FA setup started before the user enrolled neither replaces the secret nor skips the code', async () => {
  assert.deepEqual(await confirmSetup('OWN', { code: 'code of NEW' }), { saved: [], signedIn: [] });
  assert.deepEqual(await confirmSetup('OWN', { skip: true }), { saved: [], signedIn: [] });
  assert.deepEqual(await confirmSetup('OWN', { code: 'code of OWN' }), { saved: [], signedIn: ['user-1'] });
});
