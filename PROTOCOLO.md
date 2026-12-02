# Especificação do protocolo

## 1. Transporte e enquadramento

TCP sobre TLS (mínimo 1.2). Como o TCP entrega um fluxo de bytes e não mensagens,
cada mensagem usa *length-prefixing*:

    [ 4 bytes: N (inteiro sem sinal, big endian) ][ N bytes: corpo JSON UTF-8 ]

O receptor lê exatamente 4 bytes, depois exatamente N bytes (repetindo `recv` até completar).
Limites: 4 KB antes da autenticação, 64 MB depois. Fora disso a conexão é derrubada.

## 2. Envelope

```json
{
  "id": "uuid da requisição",
  "tipo": "comando | resposta | evento",
  "acao": "EXEC",
  "args": { },
  "timestamp": "2026-10-28T14:30:00Z"
}
```

O protocolo é síncrono: o controlador envia um `comando` e espera a `resposta` com o mesmo `id`.
Toda resposta tem `args.ok` (bool). Em erro, `args.erro` traz o texto.

## 3. Handshake (antes de qualquer ação)

1. Agente → `evento` `DESAFIO` com `args.nonce` (16 bytes aleatórios em hex).
2. Controlador → `comando` `AUTH` com `args.hmac = HMAC-SHA256(segredo, nonce)` em hex.
3. Agente confere (`compare_digest`). Se errar: resposta `ok:false`, espera 1 s e fecha.
4. Se certo, o agente pede aprovação ao operador local (caixa de diálogo). Negado: `ok:false` e fecha.
5. Aprovado: resposta `ok:true`; a sessão está aberta e o aviso vermelho aparece na tela do agente.

O segredo nunca trafega; o nonce novo a cada conexão impede replay. Um segundo controlador
que tente conectar durante uma sessão é recusado (um controlador por vez).

## 4. Ações

| Ação | args | campos da resposta |
|---|---|---|
| EXEC | `cmd`, `timeout`(opc., máx. 120 s) | `stdout`, `stderr`, `codigo` |
| SYSINFO | – | `so`, `usuario`, `hostname`, `cpu_percent`, `mem_total`, `mem_usada`, `discos[]` |
| LS | `caminho` | `caminho`, `pai`, `sep`, `itens[]` (`nome`, `tipo`, `tamanho`, `modificado`) |
| GET | `caminho`, `offset`, `tam` | `dados`(base64), `tamanho`, `fim`; `sha256` do arquivo inteiro quando `offset=0` |
| PUT | `caminho`, `offset`, `dados`(base64), `fim`, `sha256` | `sha256` calculado no destino (no último bloco) |
| MOUSE_MOVE | `x`, `y`, `abs` (padrão true) | – |
| MOUSE_CLICK | `botao` (`esq`/`dir`/`meio`), `duplo` | – |
| MOUSE_SCROLL | `dx`, `dy` | – |
| KEY | `texto` **ou** `combo` (lista de teclas) | – |
| SCREENSHOT | `formato` (`jpeg`/`png`), `qualidade` | `imagem`(base64), `largura`, `altura`, `formato` |
| PS | – | `processos[]` (`pid`, `nome`, `usuario`) |
| KILL | `pid` | – |
| BYE | – | – (encerra a sessão de forma limpa) |

## 5. Transferência de arquivos

Arquivos são fatiados em blocos de 256 KB (o agente aceita até 1 MB por bloco), codificados em base64.

- **GET**: o controlador pede `offset` crescente até `fim=true`. A primeira resposta traz o SHA-256
  do arquivo inteiro; o controlador calcula o hash do que recebeu e compara no fim.
- **PUT**: o agente grava em `<destino>.part`, exige que cada `offset` bata com o tamanho já recebido
  e, no bloco final, compara o SHA-256 com o enviado. Se bater, renomeia para o nome final; se não, apaga o parcial.

## 6. Erros e robustez

- JSON inválido, envelope sem `id`/`acao` ou tamanho fora do limite: o agente encerra a sessão (framing não é confiável depois disso).
- Ação desconhecida ou exceção num handler: resposta `ok:false` com a mensagem; a sessão continua.
- Queda do controlador: o `recv` falha, a sessão é encerrada, o aviso volta ao estado "aguardando" e o agente aceita nova conexão.
