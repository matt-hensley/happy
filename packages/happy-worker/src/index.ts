import { Context, Hono, Next } from 'hono';
import * as privacyKit from 'privacy-kit';
import { UserDO } from './UserDO';
import { PairingDO } from './PairingDO';

export { UserDO, PairingDO };

type Bindings = {
  USER_DO: DurableObjectNamespace<UserDO>;
  PAIRING_DO: DurableObjectNamespace<PairingDO>;
  FILES_BUCKET: R2Bucket;
  HANDY_MASTER_SECRET: string;
};

type Variables = {
  userId: string;
};

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

//
// Auth Helpers
//

async function getAuth(env: Bindings) {
  if (!env.HANDY_MASTER_SECRET) throw new Error('HANDY_MASTER_SECRET not set');
  const generator = await privacyKit.createPersistentTokenGenerator({
    service: 'handy',
    seed: env.HANDY_MASTER_SECRET
  });
  const verifier = await privacyKit.createPersistentTokenVerifier({
    service: 'handy',
    publicKey: Uint8Array.from(generator.publicKey)
  });
  return { generator, verifier };
}

//
// Middleware
//

const authMiddleware = async (c: Context<{ Bindings: Bindings; Variables: Variables }>, next: Next) => {
  const token = c.req.header('Authorization')?.split(' ')[1];
  if (!token) return c.json({ error: 'Unauthorized' }, 401);

  const { verifier } = await getAuth(c.env);
  try {
    const verified = await verifier.verify(token);
    if (!verified || typeof verified.user !== 'string') {
      return c.json({ error: 'Unauthorized' }, 401);
    }
    c.set('userId', verified.user);
    await next();
  } catch (e) {
    return c.json({ error: 'Unauthorized' }, 401);
  }
};

//
// Routes
//

app.get('/', (c) => c.text('Welcome to Happy Worker!'));

// V1 Auth
app.post('/v1/auth', async (c) => {
  const body = await c.req.json();
  const { publicKey, challenge, signature } = body;

  const tweetnacl = (await import('tweetnacl')).default;
  const pubKey = privacyKit.decodeBase64(publicKey);
  const chal = privacyKit.decodeBase64(challenge);
  const sig = privacyKit.decodeBase64(signature);

  const isValid = tweetnacl.sign.detached.verify(chal, sig, pubKey);
  if (!isValid) return c.json({ error: 'Invalid signature' }, 401);

  const publicKeyHex = privacyKit.encodeHex(pubKey);
  const userId = publicKeyHex; // Using publicKeyHex as userId for simplicity in DO routing

  // Initialize/Update UserDO
  const id = c.env.USER_DO.idFromName(userId);
  const obj = c.env.USER_DO.get(id);
  await obj.fetch(new Request(c.req.raw.url, {
    method: 'POST',
    body: JSON.stringify({ publicKey: publicKeyHex }),
    headers: { 'Content-Type': 'application/json' }
  }));

  const { generator } = await getAuth(c.env);
  const token = await generator.new({ user: userId });

  return c.json({ success: true, token });
});

// Pairing
app.post('/v1/auth/request', async (c) => {
  const body = await c.req.json();
  const pubKeyHex = privacyKit.encodeHex(privacyKit.decodeBase64(body.publicKey));
  const id = c.env.PAIRING_DO.idFromName(pubKeyHex);
  const obj = c.env.PAIRING_DO.get(id);

  const res = await obj.fetch(new Request('http://do/request', {
    method: 'POST',
    body: JSON.stringify(body)
  }));
  const data = await res.json() as any;

  if (data.state === 'authorized') {
    const { generator } = await getAuth(c.env);
    const token = await generator.new({ user: data.responseAccountId });
    return c.json({ ...data, token });
  }

  return c.json(data);
});

app.post('/v1/auth/account/request', async (c) => {
  const body = await c.req.json();
  const pubKeyHex = privacyKit.encodeHex(privacyKit.decodeBase64(body.publicKey));
  const id = c.env.PAIRING_DO.idFromName(pubKeyHex);
  const obj = c.env.PAIRING_DO.get(id);

  const res = await obj.fetch(new Request('http://do/request', {
    method: 'POST',
    body: JSON.stringify(body)
  }));
  const data = await res.json() as any;

  if (data.state === 'authorized') {
    const { generator } = await getAuth(c.env);
    const token = await generator.new({ user: data.responseAccountId });
    return c.json({ ...data, token });
  }

  return c.json(data);
});

app.post('/v1/auth/account/response', authMiddleware, async (c) => {
  const body = await c.req.json();
  const pubKeyHex = privacyKit.encodeHex(privacyKit.decodeBase64(body.publicKey));
  const id = c.env.PAIRING_DO.idFromName(pubKeyHex);
  const obj = c.env.PAIRING_DO.get(id);

  const userId = c.get('userId');
  const res = await obj.fetch(new Request('http://do/response', {
    method: 'POST',
    body: JSON.stringify({ ...body, responseAccountId: userId })
  }));
  return c.json(await res.json());
});

app.get('/v1/auth/request/status', async (c) => {
    const publicKey = c.req.query('publicKey');
    if (!publicKey) return c.json({ status: 'not_found', supportsV2: false });
    const pubKeyHex = privacyKit.encodeHex(privacyKit.decodeBase64(publicKey));
    const id = c.env.PAIRING_DO.idFromName(pubKeyHex);
    const obj = c.env.PAIRING_DO.get(id);
    const res = await obj.fetch(new Request('http://do/request', { method: 'GET' }));
    return c.json(await res.json());
});

app.post('/v1/auth/response', authMiddleware, async (c) => {
  const body = await c.req.json();
  const pubKeyHex = privacyKit.encodeHex(privacyKit.decodeBase64(body.publicKey));
  const id = c.env.PAIRING_DO.idFromName(pubKeyHex);
  const obj = c.env.PAIRING_DO.get(id);

  const userId = c.get('userId');
  const res = await obj.fetch(new Request('http://do/response', {
    method: 'POST',
    body: JSON.stringify({ ...body, responseAccountId: userId })
  }));
  return c.json(await res.json());
});

// Sessions
app.all('/v1/sessions', authMiddleware, async (c) => {
  const userId = c.get('userId');
  const id = c.env.USER_DO.idFromName(userId);
  return c.env.USER_DO.get(id).fetch(c.req.raw);
});
app.all('/v1/sessions/*', authMiddleware, async (c) => {
  const userId = c.get('userId');
  const id = c.env.USER_DO.idFromName(userId);
  return c.env.USER_DO.get(id).fetch(c.req.raw);
});

app.all('/v3/sessions/*', authMiddleware, async (c) => {
  const userId = c.get('userId');
  const id = c.env.USER_DO.idFromName(userId);
  return c.env.USER_DO.get(id).fetch(c.req.raw);
});

// WebSocket Updates
app.get('/v1/updates', async (c) => {
  if (c.req.header('Upgrade') !== 'websocket') return c.text('Expected Upgrade: websocket', 426);

  // Handshake to get token
  // In socket.io it's more complex, but here we can check query or auth header
  const token = c.req.query('token');
  if (!token) return c.text('Missing token', 401);

  const { verifier } = await getAuth(c.env);
  const verified = await verifier.verify(token);
  if (!verified) return c.text('Unauthorized', 401);

  const userId = verified.user as string;
  const id = c.env.USER_DO.idFromName(userId);
  const obj = c.env.USER_DO.get(id);

  return obj.fetch(c.req.raw);
});

// Files (R2)
app.post('/files/*', authMiddleware, async (c) => {
  const path = c.req.path.replace('/files/', '');
  await c.env.FILES_BUCKET.put(path, c.req.raw.body);
  return c.json({ success: true, path });
});

app.get('/files/*', async (c) => {
  const path = c.req.path.replace('/files/', '');
  const obj = await c.env.FILES_BUCKET.get(path);
  if (!obj) return c.text('Not Found', 404);
  return new Response(obj.body);
});

// Stubbed routes
app.all('/v1/relationships/*', (c) => c.json({ error: 'Not implemented' }, 501));

export default app;
