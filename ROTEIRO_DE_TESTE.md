# Roteiro de teste / demonstração (até 5 min)

Preparação: duas máquinas do laboratório na mesma rede. `agente.crt` copiado para a máquina do controlador.

| # | Ação | Resultado esperado |
|---|---|---|
| 1 | No agente: `python agente.py --segredo lab123` | Janela "Aguardando conexão" aparece |
| 2 | No controlador: conectar com segredo **errado** | Recusado; log do agente registra "AUTENTICACAO FALHOU" |
| 3 | Conectar com o segredo certo, **negar** no agente | Controlador recebe "negado pelo operador local" |
| 4 | Conectar de novo e **aprovar** | Janela do agente fica vermelha: "Esta máquina está sob controle remoto — Trabalho de SO" + IP do controlador |
| 5 | Aba Sistema → Obter informações | SO, usuário, hostname, CPU, memória, discos |
| 6 | Aba Shell → `whoami`, depois um comando inexistente | Saída + código 0; stderr + código ≠ 0 |
| 7 | Aba Arquivos → listar, navegar, enviar um arquivo, baixar de volta | Hashes conferem; conferir com `sha256sum` |
| 8 | Aba Mouse e teclado → mover, clicar, digitar texto, `ctrl+a` | Cursor e teclado reagem no agente |
| 9 | Aba Tela → Capturar, depois Contínuo + "clicar na imagem" | Imagem do agente; cliques na imagem acionam o mouse remoto |
| 10 | Tentar conectar um segundo controlador durante a sessão | Recusado (log do agente) |
| 11 | Fechar o controlador à força | Agente volta a "Aguardando", sem travar |
| 12 | Reconectar e apertar **Ctrl+Alt+Q** no agente | Programa fecha na hora; último registro do `agente.log` é "ENCERRANDO AGENTE" |
| 13 | Mostrar `agente.log` | Toda conexão e comando com data/hora e origem |
