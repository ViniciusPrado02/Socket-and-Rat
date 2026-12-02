# Ferramenta de Administração Remota via Sockets — Trabalho Final de SO

Controlador e agente em Python, comunicando por TCP com TLS. Uso restrito a máquinas do grupo/laboratório, com consentimento e indicador visível.

## Instalação

    python3 -m pip install -r requirements.txt
    # Linux: sudo apt install python3-tk openssl   (sessão X11; veja "Limitações")

## Execução

1. Na máquina do agente, gerar o certificado (uma vez):

        python gerar_cert.py

   Copiar o `agente.crt` (só ele, nunca a `.key`) para a máquina do controlador.

2. Iniciar o agente **manualmente**:

        python agente.py --segredo SEGREDO --porta 5000

3. No controlador:

        python controlador.py

   Informar IP, porta, segredo e o caminho do `agente.crt`, e clicar em Conectar.
   O operador na máquina do agente precisa aprovar a conexão.

**Kill switch:** `Ctrl+Alt+Q` na máquina do agente (ou o botão da janela, ou fechar a janela) encerra sessão e programa.

## Arquivos

| Arquivo | Função |
|---|---|
| `protocolo.py` | framing, envelope, assinatura do handshake (comum aos dois lados) |
| `agente.py` | servidor TCP/TLS, handlers, janela de aviso, log |
| `controlador.py` | cliente com interface Tkinter |
| `gerar_cert.py` | certificado autoassinado |
| `PROTOCOLO.md` | especificação do protocolo |
| `ROTEIRO_DE_TESTE.md` | roteiro da demonstração |

## Requisitos atendidos

| RF | Situação |
|---|---|
| RF1 conexão, autenticação, sessão | feito (HMAC no handshake + TLS + aprovação local) |
| RF2 EXEC | feito |
| RF3 SYSINFO | feito |
| RF4 listar/navegar | feito |
| RF5 transferência com integridade | feito (blocos + SHA-256) |
| RF6–RF8 mouse, cliques/rolagem, teclado | feito |
| RF9 captura de tela | feito |
| RF10 tela contínua | feito (quadros JPEG em sequência; sem dirty rectangles) |
| RF11 processos | feito |
| RF12 múltiplos agentes | **não implementado** |

## Conformidade com a Seção 3 do enunciado

- Início manual, sem instalação, sem entrada de inicialização, serviço ou tarefa agendada.
- Janela sempre no topo, vermelha durante a sessão: "Esta máquina está sob controle remoto — Trabalho de SO" + endereço do controlador.
- Aprovação explícita do operador local em cada conexão.
- Kill switch local. O atalho global só reconhece Ctrl+Alt+Q; nenhuma outra tecla é registrada.
- Log legível (`agente.log`, `controlador.log`) com data/hora, origem e comando.
- Sem ocultação, persistência, ofuscação, autocópia, disfarce ou coleta de credenciais.

## Limitações conhecidas

- Mouse/teclado via `pynput`: funciona em Windows e Linux/X11. Em Wayland a injeção não funciona sem libei/portais.
- Windows com escala de tela ≠ 100%: o agente ativa DPI awareness para alinhar coordenadas.
- Captura usa o monitor principal.
- Certificado autoassinado, fixado no controlador (sem verificação de hostname, pois conecta por IP).
- Um controlador por vez em cada agente.
