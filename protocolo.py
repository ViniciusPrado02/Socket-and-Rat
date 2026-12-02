# protocolo.py
# Parte comum ao agente e ao controlador: framing, envelope e assinatura do handshake.

import hashlib
import hmac
import json
import struct
import uuid
from datetime import datetime, timezone

MAX_MSG = 64 * 1024 * 1024      # teto de uma mensagem depois de autenticado
MAX_MSG_PRE_AUTH = 4096         # antes de autenticar ninguem manda mais que isso


class ErroProtocolo(Exception):
    pass


def agora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def msg(tipo, acao, args=None, id=None):
    return {
        "id": id or str(uuid.uuid4()),
        "tipo": tipo,
        "acao": acao,
        "args": args or {},
        "timestamp": agora(),
    }


def resposta(req, ok=True, **campos):
    campos["ok"] = ok
    return msg("resposta", req.get("acao", "?"), campos, id=req.get("id"))


def enviar(sock, m):
    corpo = json.dumps(m).encode("utf-8")
    # 4 bytes (big endian) com o tamanho do corpo, depois o corpo
    sock.sendall(struct.pack(">I", len(corpo)) + corpo)


def _ler_exato(sock, n):
    # recv pode devolver menos bytes que o pedido, entao repete ate completar
    buf = bytearray()
    while len(buf) < n:
        parte = sock.recv(n - len(buf))
        if not parte:
            raise ConnectionError("conexao encerrada pelo outro lado")
        buf.extend(parte)
    return bytes(buf)


def receber(sock, limite=MAX_MSG):
    cab = _ler_exato(sock, 4)
    (n,) = struct.unpack(">I", cab)
    if n == 0 or n > limite:
        raise ErroProtocolo("tamanho de mensagem invalido: %d" % n)
    corpo = _ler_exato(sock, n)
    try:
        m = json.loads(corpo.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ErroProtocolo("corpo nao e JSON valido")
    if not isinstance(m, dict) or "acao" not in m or "id" not in m:
        raise ErroProtocolo("envelope incompleto")
    return m


def assinar(segredo, nonce):
    return hmac.new(segredo.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
