// API local: credenciais e segredo JWT são configurados pelo ambiente.
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const pathModule = require('node:path');
const firebase = require('./firebase');
const configPath = pathModule.join(__dirname, '..', 'config.local.json');
const config = fs.existsSync(configPath) ? JSON.parse(fs.readFileSync(configPath, 'utf8')) : {};
if (!process.env.GOOGLE_APPLICATION_CREDENTIALS && config.firebaseCredentialsPath) {
  process.env.GOOGLE_APPLICATION_CREDENTIALS = config.firebaseCredentialsPath;
}
const secret = process.env.JWT_SECRET || config.jwtSecret;
const email = (process.env.ADMIN_EMAIL || config.email || '').trim().toLowerCase();
const suppliedHash = process.env.ADMIN_PASSWORD_HASH || config.passwordHash;
const fallbackPassword = process.env.ADMIN_PASSWORD;
if (!secret || secret.length < 32 || !email || (!suppliedHash && !fallbackPassword)) {
  console.error('Configure JWT_SECRET, ADMIN_EMAIL e ADMIN_PASSWORD_HASH antes de iniciar.');
  process.exit(1);
}
function makeHash(password, salt) {
  return crypto.scryptSync(password, salt, 64);
}
let salt, passwordHash;
if (suppliedHash) {
  const parts = suppliedHash.split(':');
  if (parts.length !== 2 || !/^[a-f0-9]{32}$/i.test(parts[0]) || !/^[a-f0-9]{128}$/i.test(parts[1])) {
    throw new Error('Hash da senha inválido.');
  }
  salt = parts[0];
  passwordHash = Buffer.from(parts[1], 'hex');
} else {
  salt = crypto.randomBytes(16).toString('hex');
  passwordHash = makeHash(fallbackPassword, salt);
}
function validCredentials(input) {
  if (typeof input?.email !== 'string' || typeof input.password !== 'string' || input.password.length > 1024) return false;
  const candidate = makeHash(input.password, salt);
  return crypto.timingSafeEqual(candidate, passwordHash) && input.email.trim().toLowerCase() === email;
}
const enc = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const sign = value => crypto.createHmac('sha256', secret).update(value).digest('base64url');
function token() {
  const body = `${enc({
    alg: 'HS256',
    typ: 'JWT'
  })}.${enc({
    sub: email,
    exp: Math.floor(Date.now() / 1000) + 3600
  })}`;
  return `${body}.${sign(body)}`;
}
function valid(value) {
  try {
    const parts = value.split('.');
    if (parts.length !== 3) return false;
    const expected = Buffer.from(sign(`${parts[0]}.${parts[1]}`));
    const actual = Buffer.from(parts[2]);
    if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return false;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url'));
    return payload.sub === email && Number.isFinite(payload.exp) && payload.exp > Date.now() / 1000;
  } catch {
    return false;
  }
}
const cookie = (value, age) => `session=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`;
function reply(res, status, body, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers
  });
  res.end(JSON.stringify(body));
}
http.createServer(async (req, res) => {
  const path = new URL(req.url, 'http://localhost').pathname;
  if (req.method === 'POST' && path === '/api/login') {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 4096) req.destroy();
    });
    req.on('end', () => {
      try {
        const input = JSON.parse(data);
        if (!validCredentials(input)) return reply(res, 401, {
          error: 'E-mail ou senha inválidos.'
        });
        reply(res, 200, {
          email
        }, {
          'Set-Cookie': cookie(token(), 3600)
        });
      } catch {
        reply(res, 400, {
          error: 'Requisição inválida.'
        });
      }
    });
    return;
  }
  if (req.method === 'POST' && path === '/api/logout') return reply(res, 200, {
    ok: true
  }, {
    'Set-Cookie': cookie('', 0)
  });
  if (req.method === 'GET' && path === '/api/session') {
    const value = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('session='))?.slice(8) || '';
    return valid(value) ? reply(res, 200, {
      email
    }) : reply(res, 401, {
      error: 'Sessão expirada.'
    });
  }
  if (path === '/api/products' && (req.method === 'GET' || req.method === 'PUT')) {
    const value = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('session='))?.slice(8) || '';
    if (!valid(value)) return reply(res, 401, { error: 'Sessão expirada.' });
    try {
      if (req.method === 'GET') return reply(res, 200, await firebase.listProducts());
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 16384) return reply(res, 413, { error: 'Produto muito grande.' });
      }
      let product;
      try {
        product = JSON.parse(body);
      } catch {
        return reply(res, 400, { error: 'JSON inválido.' });
      }
      if (!product || typeof product.id !== 'string' || !/^[a-zA-Z0-9-]{1,80}$/.test(product.id) ||
        !['name', 'sku', 'category', 'store'].every(key => typeof product[key] === 'string' && product[key].trim() && product[key].length <= 200) ||
        (product.barcode !== undefined && (typeof product.barcode !== 'string' || product.barcode.length > 100)) ||
        !['quantity', 'minimum', 'price'].every(key => typeof product[key] === 'number' && Number.isFinite(product[key]) && product[key] >= 0) ||
        !Number.isInteger(product.quantity) || !Number.isInteger(product.minimum)) {
        return reply(res, 400, { error: 'Dados do produto inválidos.' });
      }
      const clean = Object.fromEntries(['id', 'name', 'sku', 'barcode', 'category', 'store', 'quantity', 'minimum', 'price'].filter(key => product[key] !== undefined).map(key => [key, product[key]]));
      return reply(res, 200, await firebase.saveProduct(clean));
    } catch (error) {
      console.error('Falha ao acessar Firebase:', error.message);
      return reply(res, 503, { error: 'Não foi possível acessar o banco de dados. Verifique a configuração do servidor.' });
    }
  }
  reply(res, 404, {
    error: 'Não encontrado.'
  });
}).listen(3004, '127.0.0.1', () => console.log('API em http://127.0.0.1:3004'));
