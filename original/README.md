# SDzap

Mensageria P2P com supernó de gerência: projeto da disciplina de Sistemas Distribuídos.

**Fase 1 (atual):** login só pelo nome, lista de usuários (online em verde, offline em cinza) e **mensagens diretas 1:1** trocadas diretamente entre peers.
**Próximas fases:** grupos, troca de PDF e vários supernós com cadastro distribuído.

Só Python 3.10+ e a biblioteca padrão (`socket`, `threading`, `sqlite3`, `tkinter`).

## Como rodar

Todos os comandos rodam **nesta pasta** (onde está este README), cada um em um terminal:

```bash
python3 supernode.py          # terminal 1: o supernó (UDP 5000)
python3 peer.py               # terminal 2: um peer; digite um nome e Entrar
python3 peer.py               # terminal 3: outro peer
```

Em máquinas diferentes: `python3 peer.py --supernode 192.168.0.10:5000`.

**Demonstração em sala:** `python3 supernode.py --demo` e `python3 peer.py --demo` usam tempos curtos. Mate um peer com `kill -9` e, em ~20 s, o log do supernó mostra a sondagem e o logout forçado.

**Testes:** `python3 -m unittest -v test_sdzap`

## Arquivos

| Arquivo | Conteúdo |
|---|---|
| `protocol.py` | tempos, tipos de mensagem, JSON por UDP, enquadramento TCP |
| `supernode.py` | banco SQLite (uma tabela) e servidor UDP: uma thread por requisição, vigia e sondagem |
| `peer.py` | `Network` (toda a rede) e `App` (a janela Tkinter) |
| `test_sdzap.py` | testes de ponta a ponta em localhost |

## Arquitetura

```
             UDP (pergunta/resposta)                   UDP (pergunta/resposta)
  ┌────────┐ login, lookup, heartbeat… ┌─────────┐ …list_users, report_failure ┌────────┐
  │ peer A │ ────────────────────────► │ supernó │ ◄────────────────────────── │ peer B │
  │        │ ◄──────── probe ───────── │ SQLite  │ ────────── probe ─────────► │        │
  └────────┘                           └─────────┘                             └────────┘
       │                                                                           ▲
       └──────────────── TCP: mensagem + ACK (não passa pelo supernó) ─────────────┘
```

Para enviar, o peer pergunta ao supernó onde está o destinatário (`lookup`) e conecta direto nele. Se não conseguir, manda um **aviso de falha**, e o supernó **sonda** o destinatário: se ele não responder, recebe **logout forçado**.

### Por dentro de cada nó

```
 supernode.py                                     peer.py
┌────────────────────────────────────────────┐   ┌────────────────────────────────────────────┐
│ Supernode                                  │   │ App (Tkinter, thread principal)            │
│  socket UDP :5000                          │   │  tela de login · lista de usuários · chat  │
│   └─ serve_forever  (laço recvfrom)        │   │  poll() a cada 100 ms ◄── filas ──┐        │
│        └─ handle ─ 1 thread por datagrama  │   │  in_background(): rede fora do Tk │        │
│             └─ execute(type) ─► responde   │   ├───────────────────────────────────┼────────┤
│   └─ watch      (thread vigia, a cada 30 s)│   │ Network                           │        │
│        └─ heartbeat atrasado ─► sondagem   │   │  request()  UDP efêmero ─► supernó│        │
│   └─ probe      (1 thread por sondado)     │   │  events: Queue ───────────────────┘        │
│        └─ PROBE ×3; sem RECONNECT ─► logout│   │  socket TCP :aleatória                     │
│                                            │   │   └─ accept_loop ─► receive (1 thr/conexão)│
│ Database (sqlite3, 1 conexão + 1 lock)     │   │  socket UDP :aleatória                     │
│  users(name PK, ip, tcp_port, udp_port,    │   │   └─ probe_loop ─► reconnect               │
│        online, last_seen)                  │   │  heartbeat_loop (a cada 5 min)             │
└────────────────────────────────────────────┘   └────────────────────────────────────────────┘
                     ▲                                               ▲
                     └─────────── protocol.py (os dois importam) ────┘
                     tempos · tipos de mensagem · encode/decode JSON · frames TCP
```

O supernó guarda o IP **da origem do datagrama**; as portas TCP/UDP vêm do peer no `login`/`reconnect`.

### Fluxos

**Mensagem direta**

```
peer A                         supernó                         peer B
  │── lookup(target=B) ──────────►│                               │
  │◄── {ok, ip, tcp_port} ────────│                               │
  │── TCP connect ──────────────────────────────────────────────►│
  │── [4 bytes tam.][{"type":"message","from":"A","text":…}] ───►│
  │◄──────────────────────────────────────────────── [ack] ──────│
```

**Falha de entrega → sondagem → logout forçado**

```
peer A                         supernó                         peer B (caiu?)
  │── TCP connect ─────────────────────────────────────────── ✗ │
  │── report_failure(B) ─────────►│                               │
  │◄── {ok} ──────────────────────│── probe (UDP) ──────────────►│  até 3×, 5 s cada
  │                               │◄── reconnect ────────────────│  vivo: segue online
  │                               │   (sem resposta) ─► online=0  │  logout forçado
```

A mesma sondagem é disparada pela **vigia** (heartbeat há mais de 10 min) e por um **login com nome já online**.


## Limitações conhecidas

- Não há senha: qualquer pessoa pode usar um nome que esteja offline, e o campo `from` das mensagens não é verificado.
- Sem travessia de NAT: os peers precisam se alcançar diretamente (LAN do laboratório).
- Mensagem para usuário offline é perdida (o remetente é avisado).
- Um peer que caiu pode aparecer como online por alguns segundos/minutos.
- O histórico de conversas fica só em memória.
- Um único supernó.
