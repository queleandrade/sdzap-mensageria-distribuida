"""
supernode.py: o supernó de gerência do SDzap (versão com cluster de supernós).

O supernó sabe QUEM está online, ONDE (endereço de escuta) e com quais
chaves públicas. Mensagens entre peers online vão direto de peer para peer
(ADR 0003); para quem está offline, o supernó guarda a mensagem CIFRADA
até ela ser buscada, sem nunca ver o texto.

    python supernode.py                  # porta UDP 5000, banco sdzap.db
    python supernode.py --demo           # tempos curtos, para ver a sondagem em sala
    python supernode.py --node-id sn1 --port 5000 --db sn1.db \
        --cluster sn2=127.0.0.1:5001,sn3=127.0.0.1:5002

Threads:
  - principal:  recebe datagramas e cria uma thread para cada um
  - vigia:      procura quem está com heartbeat atrasado  -> sondagem
  - sondagem:   uma por peer suspeito: manda PROBE, espera RECONNECT
                ou aplica o logout forçado (ADR 0002)
  - cluster:    heartbeat entre supernós, detecção de falha e eleição
                simplificada (menor ID ativo)

O que esta versão acrescenta ao supernó único original:
  1. Cluster estático de supernós; cada usuário tem um supernó dono,
     escolhido por hash consistente (cluster.py).
  2. Replicação da presença (login, heartbeat, reconexão, logout e logout
     forçado) para todos os supernós, com versão: cada alteração leva o
     instante em que foi feita na origem e réplicas ignoram versões
     antigas (último escritor vence).
  3. Autenticação: toda requisição de peer é assinada (Ed25519). O primeiro
     login registra a chave pública do nome; os seguintes precisam dela.
     Retransmissões (mesmo nonce) recebem a resposta guardada; repetições
     posteriores são recusadas.
  4. Mensagens para quem está offline: o supernó guarda o texto cifrado de
     ponta a ponta, replica para os outros supernós e entrega quando o
     destinatário busca (fetch) e confirma (ack).
  5. Mensagens internas do cluster (prefixo "_") são de mão única, sem
     resposta, e só são aceitas de endereços do cluster configurado.
  6. Heartbeat entre supernós, detecção de falha e eleição simplificada
     (menor ID ativo). A vigia dos usuários segue o anel dos nós ATIVOS:
     se um supernó cai, outro passa a vigiar os usuários dele.
  7. Sincronização ao entrar: o supernó pede o diretório e as mensagens
     guardadas aos outros nós ao iniciar (anti-entropia).
  8. No Windows, um sendto para uma porta fechada não derruba o laço
     principal (SIO_UDP_CONNRESET).
  9. Contadores de pacotes consultáveis por "_stats" (instrumentação).
"""

import argparse
import collections
import json
import logging
import socket
import sqlite3
import threading
import time

import protocol as p
import security
from cluster import Node, parse_nodes, ConsistentHashRing

log = logging.getLogger("supernó")

# Mensagens internas do cluster: de mão única, sem resposta.
CLUSTER_HEARTBEAT = "_cluster_heartbeat"   # + node_id
REPLICA = "_replica"                        # + uma linha de usuário (ver Database._row)
REPLICA_MSG = "_replica_msg"                # + uma linha de mensagem guardada
SYNC_REQUEST = "_sync_request"              # + node_id: "me mande o seu estado"
ONE_WAY = {CLUSTER_HEARTBEAT, REPLICA, REPLICA_MSG, SYNC_REQUEST}

# Consulta de instrumentação (responde, sem autenticação): contadores de pacotes.
STATS = "_stats"

CLUSTER_HEARTBEAT_INTERVAL = 2.0   # supernó -> supernós: "continuo vivo"
CLUSTER_NODE_TIMEOUT = 6.0         # sem heartbeat por esse tempo -> nó inativo
MAX_CIPHERTEXT = 4 * p.MAX_TEXT + 64  # base64 de até MAX_TEXT caracteres UTF-8 + tag
REPLY_TTL = 10.0                   # s: por quanto tempo uma resposta fica guardada para retransmissões


# ===========================================================================
# Banco de dados
# ===========================================================================

class Database:
    """
    Duas tabelas: `users` (uma linha por nome registrado) e `messages`
    (mensagens cifradas guardadas para quem estava offline).

    Várias threads usam o banco ao mesmo tempo, então todo método entra
    na mesma região crítica (self.lock). Com isso uma única conexão
    SQLite pode ser compartilhada com segurança.

    `version` é o instante (time.time() do supernó de origem) da última
    alteração de presença. É o que decide qual réplica é a mais nova.
    """

    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock, self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    name      TEXT PRIMARY KEY,
                    ip        TEXT,
                    tcp_port  INTEGER,
                    udp_port  INTEGER,
                    online    INTEGER,   -- 1 = online, 0 = offline
                    last_seen REAL,      -- último login, heartbeat ou reconexão
                    version   REAL,      -- instante da última alteração, na origem
                    sign_pub  TEXT,      -- chave pública Ed25519 (base64)
                    dh_pub    TEXT       -- chave pública X25519 (base64)
                )""")
            columns = [row[1] for row in self.conn.execute("PRAGMA table_info(users)")]
            for column, kind in (("version", "REAL DEFAULT 0"), ("sign_pub", "TEXT"),
                                 ("dh_pub", "TEXT")):
                if column not in columns:   # banco criado pelo supernó original
                    self.conn.execute(f"ALTER TABLE users ADD COLUMN {column} {kind}")
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    msg_id    TEXT PRIMARY KEY,
                    sender    TEXT,
                    target    TEXT,
                    nonce     TEXT,      -- AES-GCM (base64)
                    ct        TEXT,      -- texto cifrado (base64): o supernó não lê
                    created   REAL,
                    delivered INTEGER    -- 0 = esperando, 1 = o destinatário confirmou
                )""")
            self.conn.execute("CREATE INDEX IF NOT EXISTS pending ON messages (target, delivered)")

    def close(self):
        """Fecha a conexão sob o mesmo lock das operações: nenhuma thread a usa no meio."""
        with self.lock:
            self.conn.close()

    # ---- usuários -------------------------------------------------------------

    USER_FIELDS = ("name", "ip", "tcp_port", "udp_port", "online", "version", "sign_pub", "dh_pub")

    def _row(self, name):
        """Linha completa de `name` no formato das réplicas (sem lock)."""
        row = self.conn.execute(
            "SELECT name, ip, tcp_port, udp_port, online, version, sign_pub, dh_pub "
            "FROM users WHERE name = ?", (name,)).fetchone()
        if row is None:
            return None
        r = dict(zip(self.USER_FIELDS, row))
        r["online"], r["version"] = bool(r["online"]), r["version"] or 0.0
        return r

    def keys(self, name):
        """(sign_pub, dh_pub) de `name`, ou None se o nome não estiver registrado."""
        with self.lock:
            row = self.conn.execute("SELECT sign_pub, dh_pub FROM users WHERE name = ?",
                                    (name,)).fetchone()
        return row if row and row[0] else None

    def _next_version(self, name) -> float:
        """
        Versão da próxima alteração de `name` (sem lock): o relógio local, mas
        sempre maior que a versão atual. No Windows, time.time() só avança a
        cada ~15 ms; sem isso, um logout logo após o login teria a mesma versão
        e as réplicas o ignorariam.
        """
        row = self.conn.execute("SELECT version FROM users WHERE name = ?", (name,)).fetchone()
        current = (row[0] or 0.0) if row else 0.0
        return max(time.time(), current + 1e-3)

    def login(self, name, ip, tcp_port, udp_port, sign_pub, dh_pub):
        """
        Marca `name` como online e devolve a linha gravada. Devolve None se
        o nome já estiver online em OUTRO endereço. Se for o mesmo endereço,
        é o próprio peer reenviando o login (a resposta se perdeu): aceita.
        As chaves só são gravadas no primeiro registro do nome.
        """
        with self.lock, self.conn:
            row = self.conn.execute(
                "SELECT online, ip, tcp_port, udp_port, sign_pub, dh_pub FROM users WHERE name = ?",
                (name,)).fetchone()
            if row and row[0] and tuple(row[1:4]) != (ip, tcp_port, udp_port):
                return None
            if row and row[4]:
                sign_pub, dh_pub = row[4], row[5]
            now, version = time.time(), self._next_version(name)
            self.conn.execute("INSERT OR REPLACE INTO users VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)",
                              (name, ip, tcp_port, udp_port, now, version, sign_pub, dh_pub))
            return self._row(name)

    def logout(self, name):
        """Marca `name` como offline e devolve a linha gravada (ou None)."""
        with self.lock, self.conn:
            cursor = self.conn.execute("UPDATE users SET online = 0, version = ? WHERE name = ?",
                                       (self._next_version(name), name))
            return self._row(name) if cursor.rowcount else None

    def touch(self, name, ip=None, tcp_port=None, udp_port=None):
        """
        Registra um sinal de vida (heartbeat ou reconexão), atualizando o
        endereço se ele vier. Devolve a linha gravada, ou None se o usuário
        não estiver online.
        """
        with self.lock, self.conn:
            now, version = time.time(), self._next_version(name)
            cursor = self.conn.execute(
                "UPDATE users SET last_seen = ?, version = ?, ip = COALESCE(?, ip), "
                "tcp_port = COALESCE(?, tcp_port), udp_port = COALESCE(?, udp_port) "
                "WHERE name = ? AND online = 1",
                (now, version, ip, tcp_port, udp_port, name))
            return self._row(name) if cursor.rowcount == 1 else None

    def apply_replica(self, r: dict) -> bool:
        """
        Aplica uma alteração vinda de outro supernó, só se ela for mais nova
        do que a que já temos (último escritor vence). As chaves de um nome
        já registrado nunca são trocadas. Devolve se aplicou.
        """
        with self.lock, self.conn:
            current = self.conn.execute("SELECT version, sign_pub, dh_pub FROM users WHERE name = ?",
                                        (r["name"],)).fetchone()
            if current and (current[0] or 0.0) >= float(r["version"]):
                return False
            sign_pub, dh_pub = (current[1], current[2]) if current and current[1] else \
                               (r.get("sign_pub"), r.get("dh_pub"))
            self.conn.execute("INSERT OR REPLACE INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                              (r["name"], r["ip"], int(r["tcp_port"]), int(r["udp_port"]),
                               int(bool(r["online"])), time.time(), float(r["version"]),
                               sign_pub, dh_pub))
            return True

    def rows(self) -> list:
        """Todas as linhas de usuários no formato das réplicas (para a sincronização)."""
        with self.lock:
            names = [name for (name,) in self.conn.execute("SELECT name FROM users")]
            return [self._row(name) for name in names]

    def address(self, name):
        """(ip, tcp_port, udp_port) de `name`, ou None se não estiver online."""
        with self.lock:
            return self.conn.execute(
                "SELECT ip, tcp_port, udp_port FROM users WHERE name = ? AND online = 1",
                (name,)).fetchone()

    def users(self) -> list:
        """[(nome, online?), ...] de todos os usuários, em ordem alfabética."""
        with self.lock:
            rows = self.conn.execute("SELECT name, online FROM users ORDER BY name")
            return [(name, bool(online)) for name, online in rows]

    def stale(self, deadline: float) -> list:
        """Usuários online sem sinal de vida há mais de `deadline` segundos."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT name FROM users WHERE online = 1 AND last_seen < ?",
                (time.time() - deadline,))
            return [name for (name,) in rows]

    # ---- mensagens guardadas ------------------------------------------------------

    MSG_FIELDS = ("msg_id", "sender", "target", "nonce", "ct", "created", "delivered")

    def store(self, m: dict) -> bool:
        """Guarda uma mensagem (ou a réplica de uma). Devolve se ela era nova.
        Uma réplica já entregue marca a nossa cópia como entregue também."""
        with self.lock, self.conn:
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO messages VALUES (?, ?, ?, ?, ?, ?, ?)",
                (m["msg_id"], m["sender"], m["target"], m["nonce"], m["ct"],
                 float(m["created"]), int(bool(m.get("delivered")))))
            if cursor.rowcount == 0 and m.get("delivered"):
                self.conn.execute("UPDATE messages SET delivered = 1 WHERE msg_id = ?", (m["msg_id"],))
            return cursor.rowcount == 1

    def pending(self, target: str, budget: int):
        """Mensagens não entregues para `target`, das mais antigas, até `budget` bytes.
        Devolve (mensagens, ainda há mais?)."""
        with self.lock:
            rows = self.conn.execute(
                "SELECT msg_id, sender, target, nonce, ct, created, delivered FROM messages "
                "WHERE target = ? AND delivered = 0 ORDER BY created", (target,)).fetchall()
        out, used = [], 0
        for row in rows:
            m = dict(zip(self.MSG_FIELDS, row))
            size = len(json.dumps(m))
            if out and used + size > budget:
                return out, True
            out.append(m)
            used += size
        return out, False

    def mark_delivered(self, target: str, ids) -> list:
        """Marca como entregues as mensagens `ids` de `target`. Devolve as linhas alteradas."""
        changed = []
        with self.lock, self.conn:
            for msg_id in ids:
                cursor = self.conn.execute(
                    "UPDATE messages SET delivered = 1 WHERE msg_id = ? AND target = ? "
                    "AND delivered = 0", (str(msg_id), target))
                if cursor.rowcount:
                    row = self.conn.execute(
                        "SELECT msg_id, sender, target, nonce, ct, created, delivered "
                        "FROM messages WHERE msg_id = ?", (str(msg_id),)).fetchone()
                    changed.append(dict(zip(self.MSG_FIELDS, row)))
        return changed

    def message_rows(self) -> list:
        with self.lock:
            rows = self.conn.execute(
                "SELECT msg_id, sender, target, nonce, ct, created, delivered FROM messages")
            return [dict(zip(self.MSG_FIELDS, row)) for row in rows]


# ===========================================================================
# Servidor UDP
# ===========================================================================

class Supernode:

    def __init__(self, db: Database, port: int = 5000, host: str = "0.0.0.0",
                 heartbeat_deadline=p.HEARTBEAT_DEADLINE, watch_interval=p.WATCH_INTERVAL,
                 probe_timeout=p.PROBE_TIMEOUT, probe_attempts=p.PROBE_ATTEMPTS,
                 node_id="sn1", cluster_nodes=None):
        self.db = db
        self.heartbeat_deadline = heartbeat_deadline
        self.watch_interval = watch_interval
        self.probe_timeout = probe_timeout
        self.probe_attempts = probe_attempts

        self.node_id = node_id
        self.cluster_nodes = cluster_nodes or [Node(node_id, "127.0.0.1", port)]
        self.cluster_peers = [n for n in self.cluster_nodes if n.node_id != node_id]
        self.cluster_addresses = {n.address for n in self.cluster_peers}
        self.cluster_last_seen = {node_id: time.monotonic()}
        self.cluster_lock = threading.Lock()
        self.current_leader = None
        self._rings = {}                 # conjunto de nós ativos -> anel

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if hasattr(socket, "SIO_UDP_CONNRESET"):
            # Windows: sem isto, um sendto para uma porta fechada faz o
            # próximo recvfrom falhar com WinError 10054.
            self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        self.sock.bind((host, port))
        self.sock.settimeout(0.5)        # para o laço principal perceber o stop()
        self.running = True

        # Contadores de pacotes (instrumentação para os experimentos).
        self.stats = {"received": 0, "sent": 0, "cluster_received": 0, "cluster_sent": 0}
        self.stats_lock = threading.Lock()

        # (nome, nonce) já vistos, até a requisição expirar (2 x AUTH_WINDOW):
        # uma repetição é recusada. Nos primeiros REPLY_TTL segundos, a
        # retransmissão legítima do peer recebe a mesma resposta, sem executar
        # de novo. As filas guardam a ordem de expiração: a limpeza é O(1).
        self.nonces, self.nonce_order = {}, collections.deque()
        self.replies, self.reply_order = {}, collections.deque()
        self.replies_lock = threading.Lock()

        # Sondagens em andamento: nome -> Event que a reconexão sinaliza.
        # Garante uma só sondagem por usuário de cada vez.
        self.probes = {}
        self.probes_lock = threading.Lock()

    # ---- ciclo de vida ----------------------------------------------------

    def serve_forever(self):
        log.info("%s escutando em %s:%d (UDP)", self.node_id, *self.sock.getsockname())
        threading.Thread(target=self.watch, daemon=True).start()
        if self.cluster_peers:
            threading.Thread(target=self.cluster_heartbeat, daemon=True).start()
            self.broadcast({"type": SYNC_REQUEST, "node_id": self.node_id})
        while self.running:
            try:
                data, sender = self.sock.recvfrom(p.MAX_DATAGRAM)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue                 # aviso ICMP de outro envio; o socket segue bom
            except OSError:
                break                    # socket fechado pelo stop()
            self.count("received")
            threading.Thread(target=self.handle, args=(data, sender), daemon=True).start()

    def stop(self):
        self.running = False
        self.sock.close()

    def count(self, key, n=1):
        with self.stats_lock:
            self.stats[key] += n

    def send(self, message: dict, address, cluster=False):
        try:
            self.sock.sendto(p.encode(message), address)
        except OSError:
            return
        self.count("sent")
        if cluster:
            self.count("cluster_sent")

    # ---- requisições ------------------------------------------------------

    def handle(self, data: bytes, sender):
        """Roda numa thread própria: decodifica, executa e responde."""
        try:
            request = p.decode(data)
        except ValueError:
            return                       # lixo na porta: não responde
        kind = request.get("type")
        if kind is None:
            return                       # é uma resposta, não uma requisição
        if kind in ONE_WAY:
            if sender in self.cluster_addresses:
                self.count("cluster_received")
                try:
                    self.execute_cluster(request)
                except (KeyError, TypeError, ValueError) as error:
                    log.warning("mensagem de cluster inválida de %s: %s", sender, error)
            return                       # mão única: nunca responde
        try:
            reply = self.authenticated(request, sender[0])
        except security.AuthError as error:
            reply = {"ok": False, "error": f"não autenticado: {error}"}
        except (KeyError, TypeError, ValueError) as error:
            reply = {"ok": False, "error": f"requisição inválida: {error}"}
        self.send(reply, sender)

    def authenticated(self, req: dict, sender_ip: str) -> dict:
        """Confere a assinatura do peer, trata retransmissões e executa."""
        if req["type"] == STATS:
            with self.stats_lock:
                return {"ok": True, "node_id": self.node_id, **self.stats}
        name = str(req["name"])
        keys = self.db.keys(name)
        if keys:
            security.verify(req, keys[0])
        elif req["type"] == p.LOGIN:
            security.verify(req, req["sign_pub"])     # primeiro login: registra o nome
        else:
            raise security.AuthError(f"'{name}' não está registrado")
        key = (name, str(req["nonce"]))
        now = time.monotonic()
        with self.replies_lock:
            while self.nonce_order and self.nonce_order[0][0] < now:
                self.nonces.pop(self.nonce_order.popleft()[1], None)
            while self.reply_order and self.reply_order[0][0] < now:
                self.replies.pop(self.reply_order.popleft()[1], None)
            if key in self.replies:
                return self.replies[key]
            if key in self.nonces:
                raise security.AuthError("requisição repetida")
            self.nonces[key] = None
            self.nonce_order.append((now + 2 * security.AUTH_WINDOW, key))
        reply = self.execute(req, sender_ip)
        with self.replies_lock:
            self.replies[key] = reply
            self.reply_order.append((now + REPLY_TTL, key))
        return reply

    def execute(self, req: dict, sender_ip: str) -> dict:
        """Executa uma requisição de peer já autenticada e devolve a resposta."""
        kind, name = req["type"], req["name"]

        if kind == p.LOGIN:
            # O IP vem da origem do datagrama (confiável); as portas, do peer.
            row = self.db.login(name, sender_ip, int(req["tcp_port"]), int(req["udp_port"]),
                                req["sign_pub"], req["dh_pub"])
            if row is None:
                # Pode ser o próprio usuário cujo programa travou (a assinatura
                # já provou que é a mesma pessoa). A sondagem descobre: se o
                # endereço antigo não responder, o nome fica livre em segundos.
                self.start_probe(name, "nome pedido de novo no login")
                return {"ok": False, "error": f"'{name}' já está online. Se o seu "
                        "programa travou, tente de novo em alguns segundos."}
            log.info("login: %s em %s", name, sender_ip)
            self.replicate(row)
            self.cancel_probe(name)
            return {"ok": True}

        if kind == p.LOGOUT:
            row = self.db.logout(name)
            if row:
                self.replicate(row)
            log.info("logout: %s", name)
            return {"ok": True}

        if kind == p.HEARTBEAT:
            row = self.db.touch(name)
            if row is None:
                return {"ok": False, "error": "você não está online (logout forçado?)"}
            self.replicate(row)
            return {"ok": True}

        if kind == p.RECONNECT:
            row = self.db.touch(name, sender_ip, int(req["tcp_port"]), int(req["udp_port"]))
            if row is None:
                return {"ok": False, "error": "você não está online (logout forçado?)"}
            self.replicate(row)
            log.info("reconexão: %s", name)
            self.cancel_probe(name)
            return {"ok": True}

        if kind == p.LOOKUP:
            keys = self.db.keys(req["target"])
            if keys is None:
                return {"ok": False, "error": f"{req['target']} não existe"}
            reply = {"ok": True, "online": False, "sign_pub": keys[0], "dh_pub": keys[1]}
            address = self.db.address(req["target"])
            if address is not None:
                reply.update(online=True, ip=address[0], tcp_port=address[1])
            return reply

        if kind == p.LIST_USERS:
            return {"ok": True, "users": self.db.users()}

        if kind == p.REPORT_FAILURE:
            log.info("aviso de falha: %s não alcança %s", name, req["target"])
            self.start_probe(req["target"], f"aviso de falha de {name}")
            return {"ok": True}   # responde já; a sondagem roda em segundo plano

        if kind == p.STORE_MESSAGE:
            if self.db.keys(req["target"]) is None:
                return {"ok": False, "error": f"{req['target']} não existe"}
            if len(str(req["ct"])) > MAX_CIPHERTEXT or len(str(req["msg_id"])) > 64:
                return {"ok": False, "error": "mensagem grande demais"}
            message = {"msg_id": str(req["msg_id"]), "sender": name, "target": str(req["target"]),
                       "nonce": str(req["nonce_msg"]), "ct": str(req["ct"]),
                       "created": time.time(), "delivered": False}
            if self.db.store(message):
                self.broadcast({"type": REPLICA_MSG, **message})
                log.info("mensagem guardada: %s -> %s", name, req["target"])
            return {"ok": True}

        if kind == p.FETCH_MESSAGES:
            messages, more = self.db.pending(name, p.FETCH_BUDGET)
            return {"ok": True, "messages": messages, "more": more}

        if kind == p.ACK_MESSAGES:
            for message in self.db.mark_delivered(name, list(req["ids"])[:200]):
                self.broadcast({"type": REPLICA_MSG, **message})
            return {"ok": True}

        return {"ok": False, "error": f"tipo desconhecido: {kind}"}

    # ---- cluster: replicação, sincronização e membership --------------------

    def execute_cluster(self, req: dict):
        """Mensagens de mão única vindas de outro supernó."""
        kind = req["type"]
        if kind == CLUSTER_HEARTBEAT:
            self.mark_alive(req["node_id"])
        elif kind == REPLICA:
            if self.db.apply_replica(req) and req["online"]:
                # O peer deu sinal de vida em outro supernó: se ESTE nó
                # estiver sondando o usuário, a sondagem pode parar.
                self.cancel_probe(req["name"])
        elif kind == REPLICA_MSG:
            self.db.store(req)
        elif kind == SYNC_REQUEST:
            node = self.node(req["node_id"])
            self.mark_alive(node.node_id)
            users, messages = self.db.rows(), self.db.message_rows()
            for row in users:
                self.send({"type": REPLICA, **row}, node.address, cluster=True)
            for row in messages:
                self.send({"type": REPLICA_MSG, **row}, node.address, cluster=True)
            log.info("sincronização: %d usuários e %d mensagens enviados a %s",
                     len(users), len(messages), node.node_id)

    def node(self, node_id) -> Node:
        for n in self.cluster_peers:
            if n.node_id == node_id:
                return n
        raise ValueError(f"supernó desconhecido: {node_id}")

    def mark_alive(self, node_id):
        if node_id in {n.node_id for n in self.cluster_nodes}:
            with self.cluster_lock:
                self.cluster_last_seen[node_id] = time.monotonic()

    def broadcast(self, message: dict):
        for node in self.cluster_peers:
            self.send(message, node.address, cluster=True)

    def replicate(self, row: dict):
        """Replica uma alteração de presença em todos os outros supernós (UDP)."""
        if self.cluster_peers:
            self.broadcast({"type": REPLICA, **row})

    def active_nodes(self) -> list:
        """Nós com heartbeat recente (inclui este)."""
        now = time.monotonic()
        with self.cluster_lock:
            self.cluster_last_seen[self.node_id] = now
            alive = {i for i, seen in self.cluster_last_seen.items()
                     if now - seen < CLUSTER_NODE_TIMEOUT}
        return [n for n in self.cluster_nodes if n.node_id in alive]

    def responsible(self, name: str) -> bool:
        """Este nó é o dono de `name` no anel dos nós ativos?"""
        active = self.active_nodes()
        key = frozenset(n.node_id for n in active)
        if key not in self._rings:
            self._rings[key] = ConsistentHashRing(active)
        return self._rings[key].owner(name).node_id == self.node_id

    def cluster_heartbeat(self):
        """Heartbeat entre supernós e eleição simplificada por menor ID ativo.

        Não é consenso distribuído: é detecção de falha com membership estático.
        O líder é usado só como referência nos logs; a vigia dos usuários segue
        o anel dos nós ativos (responsible()).
        """
        while self.running:
            self.broadcast({"type": CLUSTER_HEARTBEAT, "node_id": self.node_id})
            leader = min(n.node_id for n in self.active_nodes())
            if leader != self.current_leader:
                self.current_leader = leader
                log.info("ativos: %s · líder (eleição simplificada): %s",
                         ",".join(n.node_id for n in self.active_nodes()), leader)
            time.sleep(CLUSTER_HEARTBEAT_INTERVAL)

    # ---- presença: vigia e sondagem (ADR 0002) ------------------------------

    def watch(self):
        """Thread vigia: sonda quem está há tempo demais sem heartbeat."""
        while self.running:
            time.sleep(self.watch_interval)
            for name in self.db.stale(self.heartbeat_deadline):
                if self.responsible(name):
                    self.start_probe(name, "heartbeat atrasado")

    def start_probe(self, name: str, reason: str):
        with self.probes_lock:
            if name in self.probes:
                return                      # já está sendo sondado
            self.probes[name] = alive = threading.Event()
        log.info("sondagem de %s (%s)", name, reason)
        threading.Thread(target=self.probe, args=(name, alive), daemon=True).start()

    def cancel_probe(self, name: str):
        """O peer deu sinal de vida: avisa a sondagem em andamento, se houver."""
        with self.probes_lock:
            if name in self.probes:
                self.probes[name].set()

    def probe(self, name: str, alive: threading.Event):
        """Manda PROBE à porta UDP do peer; sem RECONNECT a tempo -> logout forçado."""
        try:
            for attempt in range(1, self.probe_attempts + 1):
                address = self.db.address(name)
                if address is None:
                    return                  # saiu nesse meio-tempo
                ip, _, udp_port = address
                self.send({"type": p.PROBE}, (ip, udp_port))
                log.info("sondagem de %s: tentativa %d/%d", name, attempt, self.probe_attempts)
                if alive.wait(self.probe_timeout):
                    log.info("sondagem de %s: está vivo", name)
                    return
            row = self.db.logout(name)
            if row:
                self.replicate(row)
            log.warning("logout forçado: %s não respondeu", name)
        finally:
            with self.probes_lock:
                del self.probes[name]


# ===========================================================================

def main():
    parser = argparse.ArgumentParser(description="Supernó do SDzap")
    parser.add_argument("--host", default="0.0.0.0", help="interface UDP local")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--db", default="sdzap.db")
    parser.add_argument("--node-id", default="sn1", help="identificador único deste supernó")
    parser.add_argument("--cluster", default="", help="outros nós: id=host:porta,id=host:porta")
    parser.add_argument("--demo", action="store_true",
                        help="tempos curtos: sondagem após 20 s sem heartbeat")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, datefmt="%H:%M:%S",
                        format="%(asctime)s %(message)s")
    timing = {"heartbeat_deadline": 20, "watch_interval": 5} if args.demo else {}
    # O host anunciado aos outros supernós deve ser alcançável por eles.
    advertised_host = "127.0.0.1" if args.host in ("0.0.0.0", "") else args.host
    nodes = parse_nodes(args.cluster, args.node_id, advertised_host, args.port)
    server = Supernode(Database(args.db), args.port, host=args.host,
                       node_id=args.node_id, cluster_nodes=nodes, **timing)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
