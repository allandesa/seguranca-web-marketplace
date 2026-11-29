# Correção — lógica de negócio, concorrência, webhooks, APIs modernas e fail-closed

Padrões determinísticos de correção + critério de aceitação + testes de regressão obrigatórios.

---

## 1. Condições de corrida (TOCTOU) → mutação atômica + idempotência

**Padrão A — `UPDATE` atômico condicional (preferido para saldo, estoque, cota, cupom de uso único):**
Deixe o banco testar e alterar na mesma instrução atômica, verificando quantas linhas mudaram.
```sql
-- Cupom de uso único: só consome se ainda não estiver usado
UPDATE cupons
   SET usado_em = NOW(), usado_por = :userId
 WHERE codigo = :codigo AND tenant_id = :tenantId AND usado_em IS NULL;
-- Se linhasAfetadas === 0 -> rejeitar (já usado ou inexistente)

-- Débito de saldo: nunca fica negativo mesmo com 50 chamadas paralelas
UPDATE carteiras
   SET saldo_centavos = saldo_centavos - :valorCentavos
 WHERE user_id = :userId AND tenant_id = :tenantId AND saldo_centavos >= :valorCentavos;
-- Se linhasAfetadas === 0 -> rejeitar (saldo insuficiente)
```

**Padrão B — Lock pessimista (`SELECT ... FOR UPDATE`) quando há cálculo complexo:**
Abra transação curta, trave a linha com `FOR UPDATE`, valide, grave e faça `COMMIT` **antes** de
qualquer chamada de rede externa.

**Padrão C — Chave de idempotência (`Idempotency-Key`) + Isolamento de Contexto por Requisição:**
- Para pagamentos, transferências e criação de pedidos, exija `UNIQUE (tenant_id, idempotency_key)` no
  banco, devolvendo a resposta original em reenvios.
- **Zero estado de usuário em escopo global de módulo:** passe `ctx` por argumento (ou via
  `AsyncLocalStorage` no Node) e imponha teto rígido em toda paginação (`Math.min(Number(limit) || 20, 100)`).

**Critério:** disparar N requisições simultâneas idênticas executa a operação no máximo 1 vez (ou
até o limite real do saldo/estoque), nunca gerando saldo negativo ou duplo resgate.

---

## 2. Integridade de negócio → cálculo server-side e máquina de estados

**Padrão:**
- Recalcular preços, descontos, impostos e frete no servidor a partir do banco; o cliente envia só
  `produtoId` e `quantidade` (inteiro positivo `>= 1`).
- Usar inteiros em centavos (`BIGINT`) ou `DECIMAL(15,2)` — nunca `FLOAT`/`DOUBLE` para dinheiro.
- Impor transições válidas de estado no servidor:
```js
// só confirma pedido que já passou pela etapa PAGO
const ok = await db.exec(
  "UPDATE pedidos SET status = 'CONFIRMADO' WHERE id = :id AND tenant_id = :t AND status = 'PAGO'"
);
if (ok.affectedRows === 0) throw new DomainError("Transição de estado inválida", 409);
```

**Critério:** adulterar preço/desconto/quantidade negativa no payload é ignorado ou rejeitado com
400/422; chamar endpoint de etapa final fora de ordem falha com 409/403.

---

## 3. Exceções → Fail-Closed por padrão (OWASP A10:2025)

**Padrão:** toda verificação de autenticação, autorização, escopo de tenant, assinatura ou saldo
nega o acesso se lançar erro, retornar `null`/`undefined` ou sofrer timeout. Sempre use `return`
explícito ao responder erro em middlewares.
```js
async function exigirPermissao(req, res, next) {
  try {
    const permitido = await acl.verificar(req.user?.id, req.recurso);
    if (permitido !== true) return res.status(403).json({ erro: "Acesso negado" });
    return next();
  } catch (err) {
    log.error("falha_verificacao_acl", { reqId: req.id, erro: err.message });
    return res.status(503).json({ erro: "Serviço temporariamente indisponível" }); // NUNCA next()
  }
}
```

**Critério:** simular erro/timeout na dependência de auth/ACL/validação bloqueia a operação (401/
403/503), nunca libera o recurso.

---

## 4. Webhooks seguros → HMAC no `rawBody` + tempo constante + anti-replay

**Padrão completo:**
1. Ler os bytes crus do corpo (`rawBody`) antes de qualquer parser JSON.
2. Verificar a idade do `timestamp` (rejeitar se `|agora - ts| > 300s`).
3. Calcular o HMAC sobre `timestamp + "." + rawBody` (ou formato exato do provedor) com segredo de
   env e comparar com `timingSafeEqual` (conferindo comprimento antes para não lançar exceção).
4. Gravar `event_id` numa tabela com `UNIQUE (provedor, event_id)` **dentro** da mesma transação de
   efeito de negócio (idempotência contra replay e reentregas legítimas).

```js
import crypto from "node:crypto";

function validarWebhook(rawBodyBuffer, cabecalhoAssinatura, cabecalhoTs, segredo) {
  const ts = Number(cabecalhoTs);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return false;

  const esperadoHex = crypto
    .createHmac("sha256", segredo)
    .update(`${ts}.`)
    .update(rawBodyBuffer)
    .digest("hex");

  const recebido = Buffer.from(String(cabecalhoAssinatura || ""), "utf8");
  const esperado = Buffer.from(esperadoHex, "utf8");
  if (recebido.length !== esperado.length) return false;
  return crypto.timingSafeEqual(recebido, esperado);
}
```

**Critério:** requisição sem assinatura, com 1 byte alterado no body, com timestamp vencido ou com
`event_id` repetido é rejeitada sem duplicar efeito no sistema.

---

## 5. GraphQL, WebSockets e Server Actions / RSC

**GraphQL:**
- Desativar introspection em produção (salvo API pública documentada).
- Configurar limite de profundidade (ex.: `maxDepth: 7`), custo máximo de query e limite de batch/
  aliases por requisição (para não burlar rate limit de login/OTP via 500 aliases num único POST).
- Checar autenticação, `tenant_id` e posse **dentro dos resolvers/camada de domínio**, nunca só na
  rota `/graphql`.

**WebSockets:**
- Validar o header `Origin` contra allowlist no handshake (bloqueia CSWSH).
- Autenticar na conexão **e** autorizar cada evento/inscrição de sala (`socket.join`) contra o
  `tenant_id`/`user_id` da sessão autenticada; desconectar ou revalidar quando o token expirar.

**Server Actions / RSC (Next.js e equivalentes):**
- Tratar toda função `'use server'` como rota HTTP pública: ler sessão no servidor, checar papel/
  posse/tenant e validar argumentos com schema estrito na primeira linha da função.
- Nunca passar registro cru do ORM para Client Components; projetar um DTO explícito contendo só os
  campos públicos necessários para renderizar.

---

## 6. Testes de regressão obrigatórios após correção desta classe

| # | Cenário | Execução do teste | Esperado |
|---|---|---|---|
| 1 | Concorrência (TOCTOU) | Disparar 10 requisições simultâneas (`Promise.all`) para resgatar o mesmo cupom ou sacar 100% do saldo | Exatamente 1 sucesso (200) e 9 recusas (409/422); saldo nunca negativo |
| 2 | Adulteração de valor / etapa | Enviar preço menor, quantidade negativa ou chamar etapa final sem pagamento | 400/409/422 ou recálculo pelo preço oficial do servidor |
| 3 | Exceção fail-closed | Forçar erro/timeout no validador de permissão ou assinatura | 401/403/503, operação nunca executa |
| 4 | Webhook forjado e replay | Enviar payload (a) sem assinatura, (b) com assinatura de outro body, (c) com timestamp > 5 min, (d) reenviar `event_id` válido já processado | (a, b, c) 401/400; (d) 200 idempotente ou 409 sem duplicar efeito |
| 5 | Server Action / RSC direta | Chamar action via POST cru sem sessão / com `tenantId` alheio; inspecionar payload RSC da página | 401/403 na action; zero hash/segredo/campo interno no payload serializado |
