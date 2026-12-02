#!/usr/bin/env python3
# Gera um certificado autoassinado para o agente (uso so no laboratorio).
# Copie agente.crt para a maquina do controlador para ele conferir a identidade do agente.
import subprocess, sys

cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", "agente.key", "-out", "agente.crt",
       "-days", "60", "-subj", "/CN=agente-trabalho-so"]
try:
    subprocess.run(cmd, check=True)
except FileNotFoundError:
    sys.exit("openssl nao encontrado (no Windows instale o Git for Windows e use o openssl dele)")
print("ok: agente.crt (publico) e agente.key (so fica no agente)")
