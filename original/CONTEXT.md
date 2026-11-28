# SDzap

Sistema de mensageria descentralizado (P2P) para a disciplina de Sistemas Distribuídos: usuários trocam mensagens diretamente entre si, e supernós cuidam apenas da gerência (quem está online e onde).

## Linguagem

### Nós da rede

**Peer**:
Programa cliente (com interface gráfica) de um usuário; envia e recebe mensagens diretamente de outros peers.
_Evitar_: cliente, nó comum

**Supernó**:
Nó de gerência que mantém o registro de usuários e seus endereços de escuta; nunca transporta mensagens de usuário.
_Evitar_: servidor, super peer, tracker

### Endereçamento

**Endereço de escuta**:
IP e portas em que um peer escuta: uma porta TCP para mensagens diretas e uma porta UDP para sondagens.
_Evitar_: socket em uso, socket do usuário

### Presença

**Usuário**:
Pessoa identificada apenas por um nome único; o supernó lembra de todo usuário que já entrou alguma vez.
_Evitar_: conta, cadastro, cliente

**Online**:
Estado de um usuário entre o login e o logout (voluntário ou forçado); um nome online não pode ser usado por outro login.
_Evitar_: ativo, conectado

**Heartbeat**:
Sinal periódico e espaçado que um peer online envia ao seu supernó para dizer que continua vivo.
_Evitar_: keep-alive, ping

**Aviso de falha**:
Comunicação de um peer ao supernó dizendo que não conseguiu alcançar o endereço de escuta de outro usuário.
_Evitar_: denúncia, report, erro de peer

**Sondagem**:
Verificação ativa feita pelo supernó sobre um peer suspeito (após aviso de falha, heartbeat atrasado ou login com um nome já online); termina em reconexão ou em logout forçado.
_Evitar_: ping, probe

**Reconexão**:
Resposta de um peer sondado, reafirmando ao supernó que está online e em qual endereço de escuta.
_Evitar_: re-login, pong

**Logout forçado**:
Logout aplicado pelo supernó a um usuário cuja sondagem falhou.
_Evitar_: queda, expiração, timeout

### Comunicação

**Mensagem direta**:
Mensagem de texto enviada de um peer a outro sem passar por supernó.
_Evitar_: DM, chat privado
