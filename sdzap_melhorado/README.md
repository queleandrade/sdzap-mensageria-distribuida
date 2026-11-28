# SDzap: versão com cluster de supernós

Mensageria P2P inspirada no WhatsApp, desenvolvida na disciplina de Sistemas Distribuídos (UFRB/CETEC). Esta versão evolui o código base do SDzap (`../original`, com um único supernó) para um **cluster de supernós**. Ela também acrescenta autenticação, criptografia de ponta a ponta e entrega de mensagens a usuários offline.

| Requisito do projeto | Como é atendido |
|---|---|
| Escalabilidade e alta disponibilidade | Três ou mais supernós. Cada usuário tem um supernó dono por **hash consistente** com nós virtuais. Se o dono não responde, o peer usa outro supernó e evita por 10 s o que falhou. |
| Tolerância a falhas | Heartbeat entre supernós. A vigia dos usuários passa ao anel dos nós ativos. Um supernó que reinicia pede o estado aos outros (anti-entropia). |
| Mensageria síncrona e assíncrona | Mensagem direta peer a peer por TCP com ACK, quando o destino está online. Mensagem guardada nos supernós e entregue no próximo login, quando o destino está offline. |
| Autenticação e segurança | Login com senha local. A senha abre as chaves do usuário e **não trafega na rede**. Toda requisição é assinada com Ed25519. As mensagens usam X25519, HKDF e AES-256-GCM de ponta a ponta. |
| Persistência distribuída e replicada | Cada supernó tem o seu SQLite. Presença, chaves públicas e mensagens guardadas (cifradas) são replicadas para todos. Não há banco central. |

## Requisitos

Python 3.10+ e a biblioteca `cryptography`. Os experimentos também usam `psutil`.

```bash
python -m pip install cryptography psutil
```

## Como executar (três supernós na mesma máquina)

Abra um terminal para cada supernó, nesta pasta:

```bash
python supernode.py --node-id sn1 --port 5000 --db sn1.db --cluster sn2=127.0.0.1:5001,sn3=127.0.0.1:5002
python supernode.py --node-id sn2 --port 5001 --db sn2.db --cluster sn1=127.0.0.1:5000,sn3=127.0.0.1:5002
python supernode.py --node-id sn3 --port 5002 --db sn3.db --cluster sn1=127.0.0.1:5000,sn2=127.0.0.1:5001
```

Depois, abra um terminal para cada peer:

```bash
python peer.py --supernodes sn1=127.0.0.1:5000,sn2=127.0.0.1:5001,sn3=127.0.0.1:5002
```

No primeiro acesso, o peer cria as chaves do usuário em `chaves/<nome>.key.json`, cifradas com a senha digitada. Nos acessos seguintes, a mesma senha abre as chaves. A partir do primeiro login, o nome fica registrado com aquela chave pública e ninguém mais consegue usá-lo.

Em máquinas diferentes, troque `127.0.0.1` pelos IPs reais. Use `--host 0.0.0.0` nos supernós e libere as portas UDP dos supernós no firewall. Os peers precisam alcançar uns aos outros por TCP.

## Testes e experimentos

```bash
python -m unittest -v test_cluster      # 27 testes, em localhost
python experimentos.py todos             # E1–E6, grava CSVs em resultados/
```

| Experimento | O que mede |
|---|---|
| E1 `ocioso` | Pacotes e CPU com o sistema parado: custo fixo do cluster |
| E2 `desempenho` | LIST_USERS e LOOKUP com 10, 50 e 100 usuários: latência, vazão e CPU |
| E3 `travamento` | Um supernó congela no meio da carga: disponibilidade e latência |
| E4 `reinicio` | Um supernó perde alterações enquanto está fora e volta: convergência |
| E5 `offline` | Mensagens para usuário offline, com o supernó que as guardou derrubado |
| E6 `cripto` | Custo de assinar, verificar, cifrar e decifrar |

O script compara esta versão com o supernó original (`../original/supernode.py`). Cada execução sobe processos novos em `127.0.0.1`.

## Arquivos

| Arquivo | Responsabilidade |
|---|---|
| `protocol.py` | Tempos, tipos de mensagem, JSON por UDP, frames TCP |
| `cluster.py` | Configuração dos nós e anel de hash consistente |
| `security.py` | Chaves do usuário, assinatura de requisições, cifra de ponta a ponta |
| `supernode.py` | Banco SQLite, servidor UDP, autenticação, replicação, mensagens guardadas, heartbeats, vigia e sondagem |
| `peer.py` | Rede do peer (failover, assinatura, cifra, entrega offline) e interface Tkinter |
| `test_cluster.py` | Testes de ponta a ponta em localhost |
| `experimentos.py` | Experimentos do artigo |

## Limitações conhecidas

- **Membros fixos.** A lista de supernós é estática. A eleição de líder (menor ID ativo) é simplificada e não é consenso: numa partição de rede, os dois lados podem divergir até se reencontrarem.
- **Replicação assíncrona.** É feita por UDP, sem confirmação. Um supernó que perde uma réplica só a recupera quando reinicia (sincronização ao entrar).
- **Ordem das alterações.** A ordem usa o relógio do supernó de origem (último escritor vence), então os relógios dos supernós precisam estar razoavelmente sincronizados.
- **Confiança nas chaves.** O supernó repassa as chaves públicas, e o peer confia na primeira chave que vê de cada contato (TOFU). Não há verificação manual de impressão digital, como o "número de segurança" do WhatsApp.
- **Sem sigilo futuro.** Não há *forward secrecy*: a chave de uma conversa é fixa enquanto as chaves dos usuários não mudam.
- **Rede.** Não há travessia de NAT: os peers precisam se alcançar diretamente.
