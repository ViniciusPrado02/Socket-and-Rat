#!/usr/bin/env python3
# agente.py - lado servidor (maquina administrada)
# Trabalho Final de SO - ferramenta de administracao remota via sockets
#
# Uso: python agente.py --segredo SENHA [--porta 5000]
# Precisa ser iniciado a mao. Nao se instala, nao se esconde, nao persiste.

import argparse
import base64
import getpass
import hashlib
import hmac
import io
import json
import logging
import os
import platform
import queue
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox

import mss
import psutil
from PIL import Image
from pynput import keyboard, mouse

import protocolo as p

# no Windows com escala de tela != 100% as coordenadas do mouse e da captura divergem
if sys.platform == "win32":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass

log = logging.getLogger("agente")
mouse_ctl = mouse.Controller()
teclado_ctl = keyboard.Controller()

BLOCO_MAX = 1024 * 1024


def configurar_log(caminho):
    fmt = logging.Formatter("%(asctime)s | %(message)s", "%Y-%m-%d %H:%M:%S")
    for h in (logging.FileHandler(caminho, encoding="utf-8"), logging.StreamHandler()):
        h.setFormatter(fmt)
        log.addHandler(h)
    log.setLevel(logging.INFO)


def kill(motivo):
    log.info("ENCERRANDO AGENTE (%s)", motivo)
    logging.shutdown()
    os._exit(0)


# ---------------------------------------------------------------- handlers
# cada handler recebe o dict "args" e devolve um dict com os campos da resposta.
# se der excecao, quem chamou transforma em resposta de erro.

def h_exec(a):
    cmd = a.get("cmd")
    if not isinstance(cmd, str) or not cmd.strip():
        raise ValueError("campo 'cmd' ausente")
    tempo = min(float(a.get("timeout", 30)), 120)
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       errors="replace", timeout=tempo)
    return {"stdout": r.stdout, "stderr": r.stderr, "codigo": r.returncode}


def h_sysinfo(a):
    discos = []
    for part in psutil.disk_partitions():
        try:
            u = psutil.disk_usage(part.mountpoint)
            discos.append({"ponto": part.mountpoint, "total": u.total, "livre": u.free})
        except OSError:
            pass
    mem = psutil.virtual_memory()
    return {
        "so": platform.platform(),
        "usuario": getpass.getuser(),
        "hostname": socket.gethostname(),
        "cpu_percent": psutil.cpu_percent(interval=0.3),
        "mem_total": mem.total,
        "mem_usada": mem.used,
        "discos": discos,
    }


def h_ls(a):
    caminho = os.path.abspath(a.get("caminho") or ".")
    itens = []
    with os.scandir(caminho) as it:
        for e in it:
            try:
                st = e.stat()
                itens.append({
                    "nome": e.name,
                    "tipo": "dir" if e.is_dir() else "arq",
                    "tamanho": st.st_size,
                    "modificado": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                })
            except OSError:
                itens.append({"nome": e.name, "tipo": "?", "tamanho": 0, "modificado": ""})
    itens.sort(key=lambda i: (i["tipo"] != "dir", i["nome"].lower()))
    return {"caminho": caminho, "pai": os.path.dirname(caminho), "sep": os.sep, "itens": itens}


def _sha256_arquivo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(65536), b""):
            h.update(bloco)
    return h.hexdigest()


def h_get(a):
    caminho = a["caminho"]
    off = int(a.get("offset", 0))
    tam = min(int(a.get("tam", BLOCO_MAX)), BLOCO_MAX)
    total = os.path.getsize(caminho)
    r = {}
    if off == 0:
        r["sha256"] = _sha256_arquivo(caminho)   # hash do arquivo todo, na primeira chamada
    with open(caminho, "rb") as f:
        f.seek(off)
        dados = f.read(tam)
    r.update({"dados": base64.b64encode(dados).decode(), "tamanho": total,
              "fim": off + len(dados) >= total})
    return r


def h_put(a):
    destino = a["caminho"]
    parcial = destino + ".part"
    off = int(a.get("offset", 0))
    dados = base64.b64decode(a.get("dados", ""))
    if off == 0:
        modo = "wb"
    else:
        if not os.path.exists(parcial) or os.path.getsize(parcial) != off:
            raise ValueError("offset nao bate com o que ja foi recebido")
        modo = "ab"
    with open(parcial, modo) as f:
        f.write(dados)
    if a.get("fim"):
        calculado = _sha256_arquivo(parcial)
        if calculado != a.get("sha256"):
            os.remove(parcial)
            raise ValueError("falha na verificacao de integridade (sha256)")
        os.replace(parcial, destino)
        return {"sha256": calculado}
    return {}


def h_mouse_move(a):
    x, y = int(a["x"]), int(a["y"])
    if a.get("abs", True):
        mouse_ctl.position = (x, y)
    else:
        mouse_ctl.move(x, y)
    return {}


BOTOES = {"esq": mouse.Button.left, "dir": mouse.Button.right, "meio": mouse.Button.middle}


def h_mouse_click(a):
    btn = BOTOES[a.get("botao", "esq")]
    mouse_ctl.click(btn, 2 if a.get("duplo") else 1)
    return {}


def h_mouse_scroll(a):
    mouse_ctl.scroll(int(a.get("dx", 0)), int(a.get("dy", 0)))
    return {}


K = keyboard.Key
NOMES_TECLAS = {
    "ctrl": K.ctrl, "alt": K.alt, "shift": K.shift, "enter": K.enter, "esc": K.esc,
    "tab": K.tab, "space": K.space, "backspace": K.backspace, "delete": K.delete,
    "up": K.up, "down": K.down, "left": K.left, "right": K.right,
    "home": K.home, "end": K.end, "pageup": K.page_up, "pagedown": K.page_down,
    "win": K.cmd, "cmd": K.cmd,
}


def _tecla(nome):
    n = str(nome).lower()
    if n in NOMES_TECLAS:
        return NOMES_TECLAS[n]
    if len(n) == 1:
        return n
    if hasattr(K, n):          # f1..f12 etc
        return getattr(K, n)
    raise ValueError("tecla desconhecida: %s" % nome)


def h_key(a):
    if "texto" in a:
        teclado_ctl.type(str(a["texto"]))
    elif "combo" in a:
        teclas = [_tecla(t) for t in a["combo"]]
        for t in teclas:
            teclado_ctl.press(t)
        for t in reversed(teclas):
            teclado_ctl.release(t)
    else:
        raise ValueError("informe 'texto' ou 'combo'")
    return {}


def h_screenshot(a):
    with mss.mss() as sct:
        mon = sct.monitors[1]
        img = sct.grab(mon)
        im = Image.frombytes("RGB", img.size, img.bgra, "raw", "BGRX")
    buf = io.BytesIO()
    fmt = a.get("formato", "jpeg").lower()
    if fmt == "png":
        im.save(buf, "PNG")
    else:
        fmt = "jpeg"
        im.save(buf, "JPEG", quality=int(a.get("qualidade", 60)))
    return {"formato": fmt, "largura": im.width, "altura": im.height,
            "imagem": base64.b64encode(buf.getvalue()).decode()}


def h_ps(a):
    procs = []
    for pr in psutil.process_iter(["pid", "name", "username"]):
        procs.append({"pid": pr.info["pid"], "nome": pr.info["name"], "usuario": pr.info["username"]})
    return {"processos": procs}


def h_kill(a):
    pid = int(a["pid"])
    if pid == os.getpid():
        raise ValueError("o agente nao encerra a si mesmo por aqui")
    psutil.Process(pid).terminate()
    return {}


HANDLERS = {
    "EXEC": h_exec, "SYSINFO": h_sysinfo, "LS": h_ls, "GET": h_get, "PUT": h_put,
    "MOUSE_MOVE": h_mouse_move, "MOUSE_CLICK": h_mouse_click, "MOUSE_SCROLL": h_mouse_scroll,
    "KEY": h_key, "SCREENSHOT": h_screenshot, "PS": h_ps, "KILL": h_kill,
}


def resumo(args):
    # para o log: corta strings grandes (arquivos e imagens em base64)
    def corta(v):
        return v[:80] + "..." if isinstance(v, str) and len(v) > 80 else v
    try:
        return json.dumps({k: corta(v) for k, v in args.items()}, ensure_ascii=False)
    except Exception:
        return "?"


# ---------------------------------------------------------------- janela de aviso
class Aviso:
    # Janela sempre visivel. Tkinter nao e thread-safe, entao as outras threads
    # colocam funcoes numa fila e a thread principal executa.
    def __init__(self, porta):
        self.porta = porta
        self.fila = queue.Queue()
        self.root = tk.Tk()
        self.root.title("Agente de controle remoto - Trabalho de SO")
        self.root.geometry("540x190")
        self.root.attributes("-topmost", True)
        self.root.protocol("WM_DELETE_WINDOW", lambda: kill("janela fechada"))
        self.lbl = tk.Label(self.root, font=("Arial", 14, "bold"), wraplength=500, pady=14)
        self.lbl.pack(fill="x")
        self.lbl2 = tk.Label(self.root, font=("Arial", 11), wraplength=500)
        self.lbl2.pack(fill="x")
        tk.Button(self.root, text="Encerrar agora (Ctrl+Alt+Q)",
                  command=lambda: kill("botao da janela")).pack(pady=12)
        self.controlado = False
        self._estado(None)
        self.root.after(100, self._bombear)

    def post(self, f):
        self.fila.put(f)

    def _bombear(self):
        while not self.fila.empty():
            self.fila.get()()
        if self.controlado:
            # se alguem minimizar a janela durante a sessao, ela volta
            self.root.deiconify()
            self.root.lift()
        self.root.after(100, self._bombear)

    def _estado(self, controlador):
        self.controlado = controlador is not None
        if controlador:
            self.lbl.config(text="Esta máquina está sob controle remoto — Trabalho de SO",
                            bg="#c0392b", fg="white")
            self.lbl2.config(text="Controlador conectado: %s" % controlador)
        else:
            self.lbl.config(text="Aguardando conexão (porta %d)" % self.porta, bg="#2c3e50", fg="white")
            self.lbl2.config(text="Nenhum controlador conectado.")

    def set_estado(self, controlador):
        self.post(lambda: self._estado(controlador))

    def perguntar(self, texto, espera=60):
        # chamada pela thread de rede; bloqueia ate o operador responder
        evento = threading.Event()
        res = [False]

        def mostrar():
            self.root.lift()
            res[0] = messagebox.askyesno("Pedido de controle remoto", texto, parent=self.root)
            evento.set()
        self.post(mostrar)
        evento.wait(espera)
        return res[0]


# ---------------------------------------------------------------- servidor
class Servidor:
    def __init__(self, bind, porta, segredo, cert, chave, ui):
        self.bind, self.porta, self.segredo, self.ui = bind, porta, segredo, ui
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(cert, chave)
        self.ocupado = threading.Lock()

    def rodar(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.bind, self.porta))
        s.listen(5)
        log.info("agente escutando em %s:%d (TLS)", self.bind, self.porta)
        while True:
            conn, addr = s.accept()
            threading.Thread(target=self.atender, args=(conn, addr), daemon=True).start()

    def atender(self, conn, addr):
        ip = "%s:%d" % addr
        if not self.ocupado.acquire(blocking=False):
            log.info("conexao de %s recusada: ja existe um controlador", ip)
            conn.close()
            return
        try:
            self.sessao(conn, ip)
        except (ConnectionError, ssl.SSLError, socket.timeout, p.ErroProtocolo, OSError) as e:
            log.info("sessao com %s terminou: %s", ip, e)
        except Exception:
            log.exception("erro inesperado na sessao com %s", ip)
        finally:
            self.ui.set_estado(None)
            self.ocupado.release()
            try:
                conn.close()
            except OSError:
                pass

    def sessao(self, conn, ip):
        log.info("nova conexao de %s", ip)
        conn.settimeout(15)
        tls = self.ctx.wrap_socket(conn, server_side=True)

        # handshake: desafio com nonce, controlador responde com HMAC do segredo
        nonce = secrets.token_hex(16)
        p.enviar(tls, p.msg("evento", "DESAFIO", {"nonce": nonce}))
        m = p.receber(tls, limite=p.MAX_MSG_PRE_AUTH)
        args = m.get("args") if isinstance(m.get("args"), dict) else {}
        esperado = p.assinar(self.segredo, nonce)
        if m.get("acao") != "AUTH" or not hmac.compare_digest(esperado, str(args.get("hmac", ""))):
            log.info("AUTENTICACAO FALHOU para %s", ip)
            p.enviar(tls, p.resposta(m, False, erro="autenticacao falhou"))
            time.sleep(1)       # atrapalha tentativa de forca bruta
            return

        # alem da senha, o dono da maquina precisa aprovar na hora
        if not self.ui.perguntar("O controlador %s autenticou e quer controlar esta máquina.\n\nPermitir?" % ip):
            log.info("operador local NEGOU a sessao de %s", ip)
            p.enviar(tls, p.resposta(m, False, erro="negado pelo operador local"))
            return

        p.enviar(tls, p.resposta(m, True))
        log.info("sessao ESTABELECIDA com %s", ip)
        self.ui.set_estado(ip)
        tls.settimeout(None)

        while True:
            m = p.receber(tls)
            if m.get("tipo") != "comando":
                p.enviar(tls, p.resposta(m, False, erro="esperava mensagem do tipo 'comando'"))
                continue
            acao = str(m["acao"]).upper()
            a = m.get("args") if isinstance(m.get("args"), dict) else {}
            log.info("CMD de %s: %s %s", ip, acao, resumo(a))
            if acao == "BYE":
                p.enviar(tls, p.resposta(m, True))
                log.info("controlador %s encerrou a sessao", ip)
                return
            h = HANDLERS.get(acao)
            if h is None:
                p.enviar(tls, p.resposta(m, False, erro="acao desconhecida: %s" % acao))
                continue
            try:
                p.enviar(tls, p.resposta(m, True, **h(a)))
            except Exception as e:
                log.info("erro em %s: %s", acao, e)
                p.enviar(tls, p.resposta(m, False, erro="%s: %s" % (type(e).__name__, e)))


def main():
    ap = argparse.ArgumentParser(description="Agente de administracao remota (trabalho de SO)")
    ap.add_argument("--porta", type=int, default=5000)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--segredo", help="segredo compartilhado (ou variavel RAT_SEGREDO)")
    ap.add_argument("--cert", default="agente.crt")
    ap.add_argument("--chave", default="agente.key")
    ap.add_argument("--log", default="agente.log")
    args = ap.parse_args()

    segredo = args.segredo or os.environ.get("RAT_SEGREDO") or getpass.getpass("Segredo compartilhado: ")
    if not segredo:
        sys.exit("segredo vazio")
    if not (os.path.exists(args.cert) and os.path.exists(args.chave)):
        sys.exit("certificado nao encontrado, rode gerar_cert.py primeiro")

    configurar_log(args.log)
    ui = Aviso(args.porta)
    srv = Servidor(args.bind, args.porta, segredo, args.cert, args.chave, ui)
    threading.Thread(target=srv.rodar, daemon=True).start()

    # kill switch local: so escuta ESTA combinacao, nao registra nenhuma outra tecla
    keyboard.GlobalHotKeys({"<ctrl>+<alt>+q": lambda: kill("atalho Ctrl+Alt+Q")}).start()

    ui.root.mainloop()


if __name__ == "__main__":
    main()
