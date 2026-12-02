#!/usr/bin/env python3
# controlador.py - console do operador (cliente TCP)
# Trabalho Final de SO - ferramenta de administracao remota via sockets

import base64
import hashlib
import io
import logging
import os
import socket
import ssl
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from PIL import Image, ImageTk

import protocolo as p

BLOCO = 256 * 1024
LARGURA_TELA = 960

logging.basicConfig(filename="controlador.log", level=logging.INFO, encoding="utf-8",
                    format="%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
log = logging.getLogger("controlador")


def fmt_bytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "%.1f %s" % (n, u)
        n /= 1024
    return "%.1f PB" % n


class Conexao:
    def __init__(self):
        self.sock = None
        self.lock = threading.Lock()   # uma requisicao por vez no socket
        self.destino = ""

    def conectar(self, host, porta, segredo, cafile):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False     # conectamos por IP; a confianca vem do certificado fixado
        if cafile:
            ctx.load_verify_locations(cafile)
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
            log.info("AVISO: conectando sem verificar o certificado do agente")
        raw = socket.create_connection((host, porta), timeout=10)
        s = ctx.wrap_socket(raw)
        # o agente espera o operador local aprovar, por isso o timeout generoso
        s.settimeout(90)
        d = p.receber(s, limite=p.MAX_MSG_PRE_AUTH)
        if d.get("acao") != "DESAFIO":
            s.close()
            raise p.ErroProtocolo("agente nao enviou desafio")
        auth = p.msg("comando", "AUTH", {"hmac": p.assinar(segredo, d["args"]["nonce"])})
        p.enviar(s, auth)
        r = p.receber(s, limite=p.MAX_MSG_PRE_AUTH)
        if not r["args"].get("ok"):
            s.close()
            raise PermissionError(r["args"].get("erro", "recusado"))
        self.sock = s
        self.destino = "%s:%d" % (host, porta)
        log.info("conectado a %s", self.destino)

    def chamar(self, acao, args=None, timeout=60):
        with self.lock:
            if not self.sock:
                raise ConnectionError("nao conectado")
            m = p.msg("comando", acao, args)
            log.info("-> %s %s", acao, {k: (v[:60] if isinstance(v, str) else v) for k, v in (args or {}).items()})
            try:
                self.sock.settimeout(timeout)
                p.enviar(self.sock, m)
                while True:
                    r = p.receber(self.sock)
                    if r.get("id") == m["id"]:
                        return r["args"]
            except (OSError, p.ErroProtocolo):
                self.fechar()
                raise

    def fechar(self):
        s, self.sock = self.sock, None
        if s:
            try:
                s.close()
            except OSError:
                pass


class App:
    def __init__(self, root):
        self.root = root
        self.con = Conexao()
        self.capturando = False
        self.escala = 1.0
        self.sep = "/"
        self.pai = ""
        root.title("Controlador - Trabalho de SO")
        root.geometry("1020x720")
        self._topo()
        self.nb = ttk.Notebook(root)
        self.nb.pack(fill="both", expand=True, padx=6, pady=4)
        self._aba_shell()
        self._aba_sistema()
        self._aba_arquivos()
        self._aba_entrada()
        self._aba_tela()
        self._aba_processos()
        self.saida_log = scrolledtext.ScrolledText(root, height=6, state="disabled")
        self.saida_log.pack(fill="x", padx=6, pady=(0, 6))
        root.protocol("WM_DELETE_WINDOW", self.sair)

    # ------------------------------------------------------------ infra
    def escrever_log(self, texto):
        log.info(texto)
        self.saida_log.config(state="normal")
        self.saida_log.insert("end", texto + "\n")
        self.saida_log.see("end")
        self.saida_log.config(state="disabled")

    def bg(self, fn, ok=None, erro=None):
        # roda fn numa thread para nao travar a interface
        def tarefa():
            try:
                r = fn()
            except Exception as e:
                err = e
                self.root.after(0, lambda: self._falhou(err, erro))
                return
            if ok:
                self.root.after(0, lambda: ok(r))
        threading.Thread(target=tarefa, daemon=True).start()

    def _falhou(self, e, cb):
        self.escrever_log("ERRO: %s" % e)
        if not self.con.sock:
            self.lbl_status.config(text="desconectado", fg="red")
        if cb:
            cb()

    def rpc(self, acao, args=None, ok=None, erro=None, timeout=60):
        def depois(r):
            if not r.get("ok"):
                self.escrever_log("%s falhou: %s" % (acao, r.get("erro")))
                if erro:
                    erro()
            elif ok:
                ok(r)
        self.bg(lambda: self.con.chamar(acao, args, timeout), depois, erro)

    # ------------------------------------------------------------ interface
    def _topo(self):
        f = ttk.Frame(self.root)
        f.pack(fill="x", padx=6, pady=6)
        self.v_host = tk.StringVar(value="127.0.0.1")
        self.v_porta = tk.StringVar(value="5000")
        self.v_segredo = tk.StringVar()
        self.v_cert = tk.StringVar(value="agente.crt")
        for i, (rot, var, larg, mostrar) in enumerate([
                ("Agente", self.v_host, 16, ""), ("Porta", self.v_porta, 6, ""),
                ("Segredo", self.v_segredo, 14, "*"), ("Certificado", self.v_cert, 16, "")]):
            ttk.Label(f, text=rot).grid(row=0, column=i * 2, padx=(6, 2))
            ttk.Entry(f, textvariable=var, width=larg, show=mostrar).grid(row=0, column=i * 2 + 1)
        self.btn_con = ttk.Button(f, text="Conectar", command=self.conectar)
        self.btn_con.grid(row=0, column=8, padx=8)
        ttk.Button(f, text="Desconectar", command=self.desconectar).grid(row=0, column=9)
        self.lbl_status = tk.Label(f, text="desconectado", fg="red")
        self.lbl_status.grid(row=0, column=10, padx=10)

    def _aba_shell(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Shell")
        linha = ttk.Frame(f)
        linha.pack(fill="x", pady=4)
        self.v_cmd = tk.StringVar()
        e = ttk.Entry(linha, textvariable=self.v_cmd)
        e.pack(side="left", fill="x", expand=True, padx=4)
        e.bind("<Return>", lambda _: self.executar())
        ttk.Button(linha, text="Executar", command=self.executar).pack(side="left", padx=4)
        self.t_shell = scrolledtext.ScrolledText(f, state="disabled")
        self.t_shell.pack(fill="both", expand=True)

    def _aba_sistema(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Sistema")
        ttk.Button(f, text="Obter informações", command=self.sysinfo).pack(anchor="w", padx=4, pady=4)
        self.t_sys = scrolledtext.ScrolledText(f, state="disabled")
        self.t_sys.pack(fill="both", expand=True)

    def _aba_arquivos(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Arquivos")
        linha = ttk.Frame(f)
        linha.pack(fill="x", pady=4)
        self.v_dir = tk.StringVar(value=".")
        e = ttk.Entry(linha, textvariable=self.v_dir)
        e.pack(side="left", fill="x", expand=True, padx=4)
        e.bind("<Return>", lambda _: self.listar())
        ttk.Button(linha, text="Listar", command=self.listar).pack(side="left", padx=2)
        ttk.Button(linha, text="Subir (..)", command=lambda: self.listar(self.pai)).pack(side="left", padx=2)
        ttk.Button(linha, text="Baixar", command=self.baixar).pack(side="left", padx=2)
        ttk.Button(linha, text="Enviar arquivo", command=self.enviar).pack(side="left", padx=2)
        cols = ("nome", "tipo", "tamanho", "modificado")
        self.tv_arq = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (380, 60, 100, 160)):
            self.tv_arq.heading(c, text=c.capitalize())
            self.tv_arq.column(c, width=w)
        self.tv_arq.pack(fill="both", expand=True)
        self.tv_arq.bind("<Double-1>", self._duplo_arq)

    def _aba_entrada(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Mouse e teclado")
        self.v_x, self.v_y = tk.StringVar(value="400"), tk.StringVar(value="300")
        ttk.Label(f, text="x").grid(row=0, column=0, padx=4, pady=8)
        ttk.Entry(f, textvariable=self.v_x, width=7).grid(row=0, column=1)
        ttk.Label(f, text="y").grid(row=0, column=2, padx=4)
        ttk.Entry(f, textvariable=self.v_y, width=7).grid(row=0, column=3)
        ttk.Button(f, text="Mover (absoluto)", command=lambda: self.mover(True)).grid(row=0, column=4, padx=4)
        ttk.Button(f, text="Mover (relativo)", command=lambda: self.mover(False)).grid(row=0, column=5, padx=4)
        for i, (rot, b, d) in enumerate([("Clique esq.", "esq", False), ("Clique dir.", "dir", False),
                                         ("Clique meio", "meio", False), ("Duplo clique", "esq", True)]):
            ttk.Button(f, text=rot, command=lambda b=b, d=d: self.clicar(b, d)).grid(row=1, column=i, padx=4, pady=4)
        ttk.Button(f, text="Rolar ↑", command=lambda: self.rolar(3)).grid(row=1, column=4, padx=4)
        ttk.Button(f, text="Rolar ↓", command=lambda: self.rolar(-3)).grid(row=1, column=5, padx=4)
        self.v_texto = tk.StringVar()
        ttk.Label(f, text="Digitar texto").grid(row=2, column=0, columnspan=2, sticky="w", padx=4, pady=(14, 2))
        ttk.Entry(f, textvariable=self.v_texto, width=40).grid(row=3, column=0, columnspan=4, padx=4, sticky="w")
        ttk.Button(f, text="Enviar texto", command=self.digitar).grid(row=3, column=4, padx=4)
        self.v_combo = tk.StringVar(value="ctrl+c")
        ttk.Label(f, text="Combinação (ex: ctrl+shift+esc, alt+tab)").grid(row=4, column=0, columnspan=4, sticky="w", padx=4, pady=(14, 2))
        ttk.Entry(f, textvariable=self.v_combo, width=40).grid(row=5, column=0, columnspan=4, padx=4, sticky="w")
        ttk.Button(f, text="Enviar combinação", command=self.combo).grid(row=5, column=4, padx=4)

    def _aba_tela(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Tela")
        barra = ttk.Frame(f)
        barra.pack(fill="x", pady=4)
        ttk.Button(barra, text="Capturar", command=self.capturar).pack(side="left", padx=4)
        self.v_cont = tk.BooleanVar()
        ttk.Checkbutton(barra, text="Contínuo", variable=self.v_cont, command=self.capturar).pack(side="left", padx=4)
        self.v_clicar = tk.BooleanVar()
        ttk.Checkbutton(barra, text="Clicar na imagem controla o mouse", variable=self.v_clicar).pack(side="left", padx=8)
        self.lbl_img = tk.Label(f, bg="black")
        self.lbl_img.pack(anchor="nw")
        self.lbl_img.bind("<Button-1>", lambda ev: self._clique_img(ev, "esq"))
        self.lbl_img.bind("<Button-3>", lambda ev: self._clique_img(ev, "dir"))

    def _aba_processos(self):
        f = ttk.Frame(self.nb)
        self.nb.add(f, text="Processos")
        barra = ttk.Frame(f)
        barra.pack(fill="x", pady=4)
        ttk.Button(barra, text="Listar", command=self.listar_ps).pack(side="left", padx=4)
        ttk.Button(barra, text="Encerrar selecionado", command=self.matar).pack(side="left", padx=4)
        cols = ("pid", "nome", "usuario")
        self.tv_ps = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (80, 300, 200)):
            self.tv_ps.heading(c, text=c.upper() if c == "pid" else c.capitalize())
            self.tv_ps.column(c, width=w)
        self.tv_ps.pack(fill="both", expand=True)

    # ------------------------------------------------------------ conexao
    def conectar(self):
        try:
            porta = int(self.v_porta.get())
        except ValueError:
            return messagebox.showerror("Erro", "Porta inválida")
        host, segredo, cert = self.v_host.get().strip(), self.v_segredo.get(), self.v_cert.get().strip()
        if not segredo:
            return messagebox.showerror("Erro", "Informe o segredo")
        self.lbl_status.config(text="aguardando aprovação no agente...", fg="orange")
        self.bg(lambda: self.con.conectar(host, porta, segredo, cert or None),
                lambda _: (self.lbl_status.config(text="conectado a " + self.con.destino, fg="green"),
                           self.escrever_log("conectado a " + self.con.destino)),
                lambda: self.lbl_status.config(text="desconectado", fg="red"))

    def desconectar(self):
        self.v_cont.set(False)
        if self.con.sock:
            def fim():
                try:
                    self.con.chamar("BYE", timeout=5)
                except Exception:
                    pass
                self.con.fechar()
            self.bg(fim, lambda _: self.lbl_status.config(text="desconectado", fg="red"))

    def sair(self):
        try:
            if self.con.sock:
                self.con.chamar("BYE", timeout=2)
        except Exception:
            pass
        self.con.fechar()
        self.root.destroy()

    # ------------------------------------------------------------ comandos
    def _texto(self, widget, conteudo):
        widget.config(state="normal")
        widget.insert("end", conteudo)
        widget.see("end")
        widget.config(state="disabled")

    def executar(self):
        cmd = self.v_cmd.get().strip()
        if not cmd:
            return
        self._texto(self.t_shell, "$ %s\n" % cmd)

        def ok(r):
            self._texto(self.t_shell, r["stdout"])
            if r["stderr"]:
                self._texto(self.t_shell, "[stderr]\n" + r["stderr"])
            self._texto(self.t_shell, "[código de saída: %s]\n\n" % r["codigo"])
        self.rpc("EXEC", {"cmd": cmd}, ok, timeout=130)
        self.v_cmd.set("")

    def sysinfo(self):
        def ok(r):
            linhas = ["SO: %s" % r["so"], "Usuário: %s" % r["usuario"], "Hostname: %s" % r["hostname"],
                      "CPU: %.1f%%" % r["cpu_percent"],
                      "Memória: %s de %s" % (fmt_bytes(r["mem_usada"]), fmt_bytes(r["mem_total"])), "", "Discos:"]
            for d in r["discos"]:
                linhas.append("  %s  livre %s de %s" % (d["ponto"], fmt_bytes(d["livre"]), fmt_bytes(d["total"])))
            self.t_sys.config(state="normal")
            self.t_sys.delete("1.0", "end")
            self.t_sys.config(state="disabled")
            self._texto(self.t_sys, "\n".join(linhas) + "\n")
        self.rpc("SYSINFO", None, ok)

    # ---- arquivos
    def listar(self, caminho=None):
        caminho = caminho if caminho is not None else self.v_dir.get()

        def ok(r):
            self.sep, self.pai = r["sep"], r["pai"]
            self.v_dir.set(r["caminho"])
            self.tv_arq.delete(*self.tv_arq.get_children())
            for i in r["itens"]:
                self.tv_arq.insert("", "end", values=(i["nome"], i["tipo"], fmt_bytes(i["tamanho"]) if i["tipo"] == "arq" else "", i["modificado"]))
        self.rpc("LS", {"caminho": caminho}, ok)

    def _caminho_remoto(self, nome):
        return self.v_dir.get().rstrip(self.sep) + self.sep + nome

    def _duplo_arq(self, _):
        sel = self.tv_arq.selection()
        if sel:
            nome, tipo = self.tv_arq.item(sel[0])["values"][:2]
            if tipo == "dir":
                self.listar(self._caminho_remoto(str(nome)))

    def baixar(self):
        sel = self.tv_arq.selection()
        if not sel:
            return
        nome, tipo = self.tv_arq.item(sel[0])["values"][:2]
        if tipo != "arq":
            return
        nome = str(nome)
        local = filedialog.asksaveasfilename(initialfile=nome)
        if not local:
            return
        remoto = self._caminho_remoto(nome)

        def tarefa():
            off, h, esperado = 0, hashlib.sha256(), None
            with open(local, "wb") as f:
                while True:
                    r = self.con.chamar("GET", {"caminho": remoto, "offset": off, "tam": BLOCO})
                    if not r["ok"]:
                        raise RuntimeError(r["erro"])
                    if off == 0:
                        esperado = r["sha256"]
                    d = base64.b64decode(r["dados"])
                    f.write(d)
                    h.update(d)
                    off += len(d)
                    if r["fim"]:
                        break
            if h.hexdigest() != esperado:
                raise RuntimeError("hash do arquivo baixado não confere")
            return off
        self.escrever_log("baixando %s ..." % remoto)
        self.bg(tarefa, lambda n: self.escrever_log("download ok (%s, sha256 conferido)" % fmt_bytes(n)))

    def enviar(self):
        local = filedialog.askopenfilename()
        if not local:
            return
        remoto = self._caminho_remoto(os.path.basename(local))

        def tarefa():
            h = hashlib.sha256()
            with open(local, "rb") as f:
                for b in iter(lambda: f.read(65536), b""):
                    h.update(b)
            total, off = os.path.getsize(local), 0
            with open(local, "rb") as f:
                while True:
                    d = f.read(BLOCO)
                    fim = off + len(d) >= total
                    r = self.con.chamar("PUT", {"caminho": remoto, "offset": off,
                                                "dados": base64.b64encode(d).decode(),
                                                "fim": fim, "sha256": h.hexdigest()})
                    if not r["ok"]:
                        raise RuntimeError(r["erro"])
                    off += len(d)
                    if fim:
                        return total
        self.escrever_log("enviando %s ..." % local)
        self.bg(tarefa, lambda n: (self.escrever_log("upload ok (%s, integridade verificada pelo agente)" % fmt_bytes(n)), self.listar()))

    # ---- mouse e teclado
    def mover(self, absoluto):
        try:
            x, y = int(self.v_x.get()), int(self.v_y.get())
        except ValueError:
            return
        self.rpc("MOUSE_MOVE", {"x": x, "y": y, "abs": absoluto})

    def clicar(self, botao, duplo):
        self.rpc("MOUSE_CLICK", {"botao": botao, "duplo": duplo})

    def rolar(self, dy):
        self.rpc("MOUSE_SCROLL", {"dx": 0, "dy": dy})

    def digitar(self):
        if self.v_texto.get():
            self.rpc("KEY", {"texto": self.v_texto.get()})

    def combo(self):
        teclas = [t.strip() for t in self.v_combo.get().split("+") if t.strip()]
        if teclas:
            self.rpc("KEY", {"combo": teclas})

    # ---- tela
    def capturar(self):
        if self.capturando or not self.con.sock:
            return
        self.capturando = True

        def ok(r):
            self.capturando = False
            im = Image.open(io.BytesIO(base64.b64decode(r["imagem"])))
            self.escala = r["largura"] / LARGURA_TELA
            im = im.resize((LARGURA_TELA, int(r["altura"] / self.escala)))
            self.foto = ImageTk.PhotoImage(im)      # guarda referencia senao o Tk apaga
            self.lbl_img.config(image=self.foto)
            if self.v_cont.get():
                self.root.after(100, self.capturar)

        def erro():
            self.capturando = False
        self.rpc("SCREENSHOT", {"formato": "jpeg", "qualidade": 50}, ok, erro)

    def _clique_img(self, ev, botao):
        if not self.v_clicar.get():
            return
        x, y = int(ev.x * self.escala), int(ev.y * self.escala)

        def depois(_):
            self.rpc("MOUSE_CLICK", {"botao": botao, "duplo": False})
        self.rpc("MOUSE_MOVE", {"x": x, "y": y, "abs": True}, depois)

    # ---- processos
    def listar_ps(self):
        def ok(r):
            self.tv_ps.delete(*self.tv_ps.get_children())
            for pr in sorted(r["processos"], key=lambda x: (x["nome"] or "").lower()):
                self.tv_ps.insert("", "end", values=(pr["pid"], pr["nome"], pr["usuario"]))
        self.rpc("PS", None, ok)

    def matar(self):
        sel = self.tv_ps.selection()
        if not sel:
            return
        pid, nome = self.tv_ps.item(sel[0])["values"][:2]
        if messagebox.askyesno("Confirmar", "Encerrar %s (PID %s) no agente?" % (nome, pid)):
            self.rpc("KILL", {"pid": int(pid)}, lambda _: (self.escrever_log("processo %s encerrado" % pid), self.listar_ps()))


if __name__ == "__main__":
    raiz = tk.Tk()
    App(raiz)
    raiz.mainloop()
