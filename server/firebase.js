// A chave de serviço é lida somente no servidor, fora do código-fonte.
const fs = require('node:fs/promises')
const crypto = require('node:crypto')

const databaseUrl = 'https://sistema-de-lojas-bceb2-default-rtdb.firebaseio.com'
let cachedToken

async function accessToken() {
  if (cachedToken && cachedToken.expiresAt > Date.now() + 60000) return cachedToken.value
  const path = process.env.GOOGLE_APPLICATION_CREDENTIALS
  const credentials = process.env.FIREBASE_SERVICE_ACCOUNT_JSON
  if (!path && !credentials) throw new Error('Configure as credenciais da conta de serviço no servidor.')
  const account = JSON.parse(credentials || await fs.readFile(path, 'utf8'))
  if (account.project_id !== 'sistema-de-lojas-bceb2' || !account.client_email || !account.private_key) {
    throw new Error('A chave de serviço não pertence ao projeto Firebase configurado.')
  }
  const now = Math.floor(Date.now() / 1000)
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const assertion = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({
    iss: account.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  })}`
  const signature = crypto.sign('RSA-SHA256', Buffer.from(assertion), account.private_key).toString('base64url')
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${assertion}.${signature}` }),
  })
  if (!response.ok) throw new Error('Não foi possível autenticar a conta de serviço no Google.')
  const result = await response.json()
  cachedToken = { value: result.access_token, expiresAt: Date.now() + result.expires_in * 1000 }
  return cachedToken.value
}

async function request(path, options = {}) {
  const token = await accessToken()
  const response = await fetch(`${databaseUrl}/${path}.json`, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
  })
  if (!response.ok) throw new Error(`O Firebase recusou a operação (HTTP ${response.status}).`)
  return response.json()
}

module.exports = {
  listProducts: () => request('produtos'),
  saveProduct: product => request(`produtos/${encodeURIComponent(product.id)}`, { method: 'PUT', body: JSON.stringify(product) }),
}
