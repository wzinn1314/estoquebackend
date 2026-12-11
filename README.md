# Estoque.simples — backend

API Node.js para autenticação e produtos do sistema de estoque. Requer Node.js 20 ou superior. O servidor local escuta em `127.0.0.1:3004` e usa o Firebase Realtime Database do projeto configurado em `server/firebase.js`.

## Configuração local

Configure as variáveis abaixo no mesmo terminal antes de iniciar. A chave de serviço deve ficar fora do repositório.

```powershell
$env:JWT_SECRET = 'substitua-por-um-segredo-aleatorio-com-32-caracteres-ou-mais'
$env:ADMIN_EMAIL = 'admin@loja.com'
$env:ADMIN_PASSWORD = 'substitua-por-uma-senha-forte'
$env:GOOGLE_APPLICATION_CREDENTIALS = 'C:\caminho-privado\conta-de-servico.json'
npm start
```

O servidor transforma `ADMIN_PASSWORD` em hash scrypt em memória ao iniciar. Para não manter a senha em texto na variável de ambiente, use `ADMIN_PASSWORD_HASH` no formato `salt_hex:hash_hex`, com 16 bytes de salt e 64 bytes de hash scrypt. Nunca envie credenciais, `.env` ou `config.local.json` ao Git.

A versão atual atende ao desenvolvimento local: para produção ainda são necessários configuração de HTTPS, autenticação para múltiplos usuários e lojas, limitação de tentativas e implantação adequada. O frontend usa um proxy para `/api` durante o desenvolvimento.

## Vercel

A função em `api/index.js` atende às rotas `/api/login`, `/api/session`, `/api/logout` e `/api/products`. Acesse `/` ou `/api/health` para verificar a configuração básica; essa verificação não testa o Firebase.

Nas configurações do projeto na Vercel, defina `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH` e `FIREBASE_SERVICE_ACCOUNT_JSON`. A última variável deve conter o JSON completo da conta de serviço, cadastrado como segredo no painel da Vercel; nunca a inclua no código ou em arquivos versionados. Em vez do hash, `ADMIN_PASSWORD` pode ser usado para desenvolvimento, mas é preferível configurar o hash. Faça um novo deploy depois de atualizar as variáveis.

O arquivo de credenciais usado localmente e o `config.local.json` não são disponibilizados automaticamente na Vercel. O frontend hospedado precisa encaminhar suas chamadas `/api` para este backend no mesmo domínio do frontend, por exemplo, com um rewrite no projeto do frontend. Defina o endereço real do backend antes de configurar o rewrite; não publique credenciais no frontend.
