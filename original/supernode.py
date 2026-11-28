"""
supernode.py: o supernó de gerência do SDzap.

O supernó só sabe QUEM está online e ONDE (endereço de escuta). Ele
nunca vê as mensagens, que vão direto de peer para peer (ADR 0003).

    python supernode.py                  # porta UDP 5000, banco sdzap.db
    python supernode.py --demo           # tempos curtos, para ver a sondagem em sala

Threads:
  - principal:  recebe datagramas e cria uma thread para cada um
  - vigia:      procura quem está com heartbeat atrasado  -> sondagem
  - sondagem:   uma por peer suspeito: manda PROBE, espera RECONNECT
                ou aplica o logout forçado (ADR 0002)
"""

import argparse
import logging
import socket
import sqlite3
import threading
import time

import protocol as p

log = logging.getLogger("supernó")


# ===========================================================================
# Banco de dados
# ===========================================================================

class Database:
    """
    Uma tabela só, com uma linha por usuário que já entrou alguma vez.

    Várias threads usam o banco ao mesmo tempo, então todo método entra
    na mesma região crítica (self.lock). Com isso uma única conexão
    SQLite pode ser compartilhada com segurança.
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
                    last_seen REAL       -- último login, heartbeat ou reconexão
                )""")

    def login(self, name, ip, tcp_port, udp_port) -> bool:
        """
        Marca `name` como online. Devolve False se o nome já estiver online
        em OUTRO endereço. Se for o mesmo endereço, é o próprio peer
        reenviando o login (a resposta anterior se perdeu): aceita de novo.
        """
        with self.lock, self.conn:
            row = self.conn.execute(
                "SELECT online, ip, tcp_port, udp_port FROM users WHERE name = ?",
                (name,)).fetchone()
            if row and row[0] and tuple(row[1:]) != (ip, tcp_port, udp_port):
                return False
            self.conn.execute("INSERT OR REPLACE INTO users VALUES (?, ?, ?, ?, 1, ?)",
                              (name, ip, tcp_port, udp_port, time.time()))
            return True

    def logout(self, name) -> None:
        with self.lock, self.conn:
            self.conn.execute("UPDATE users SET online = 0 WHERE name = ?", (name,))

    def touch(self, name, ip=None, tcp_port=None, udp_port=None) -> bool:
        """
        Registra um sinal de vida (heartbeat ou reconexão), atualizando o
        endereço se ele vier. Devolve False se o usuário não estiver online.
        """
        with self.lock, self.conn:
            cursor = self.conn.execute(
                "UPDATE users SET last_seen = ?, ip = COALESCE(?, ip), "
                "tcp_port = COALESCE(?, tcp_port), udp_port = COALESCE(?, udp_port) "
                "WHERE name = ? AND online = 1",
                (time.time(), ip, tcp_port, udp_port, name))
            return cursor.rowcount == 1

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


# ===========================================================================
# Servidor UDP
# ===========================================================================

class Supernode:

    def __init__(self, db: Database, port: int = 5000, host: str = "0.0.0.0",
                 heartbeat_deadline=p.HEARTBEAT_DEADLINE, watch_interval=p.WATCH_INTERVAL,
                 probe_timeout=p.PROBE_TIMEOUT, probe_attempts=p.PROBE_ATTEMPTS):
        self.db = db
        self.heartbeat_deadline = heartbeat_deadline
        self.watch_interval = watch_interval
        self.probe_timeout = probe_timeout
        self.probe_attempts = probe_attempts

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.5)   # para o laço principal perceber o stop()
        self.running = True

        # Sondagens em andamento: nome -> Event que a reconexão sinaliza.
        # Garante uma só sondagem por usuário de cada vez.
        self.probes = {}
        self.probes_lock = threading.Lock()

    # ---- ciclo de vida ----------------------------------------------------

    def serve_forever(self):
        log.info("escutando em %s:%d (UDP)", *self.sock.getsockname())
        threading.Thread(target=self.watch, daemon=True).start()
        while self.running:
            try:
                data, sender = self.sock.recvfrom(p.MAX_DATAGRAM)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(data, sender), daemon=True).start()

    def stop(self):
        self.running = False
        self.sock.close()

    # ---- requisições ------------------------------------------------------

    def handle(self, data: bytes, sender):
        """Roda numa thread própria: decodifica, executa e responde."""
        try:
            request = p.decode(data)
            reply = self.execute(request, sender_ip=sender[0])
        except (ValueError, KeyError, TypeError) as error:
            reply = {"ok": False, "error": f"requisição inválida: {error}"}
        try:
            self.sock.sendto(p.encode(reply), sender)
        except OSError:
            pass

    def execute(self, req: dict, sender_ip: str) -> dict:
        """Executa uma requisição e devolve a resposta."""
        kind, name = req["type"], req["name"]

        if kind == p.LOGIN:
            # O IP vem da origem do datagrama (confiável); as portas, do peer.
            if not self.db.login(name, sender_ip, int(req["tcp_port"]), int(req["udp_port"])):
                # Pode ser alguém usando o nome, ou o próprio usuário cujo
                # programa travou. A sondagem descobre: se o dono antigo não
                # responder, o nome fica livre em alguns segundos.
                self.start_probe(name, "nome pedido de novo no login")
                return {"ok": False, "error": f"'{name}' já está online. Se o seu "
                        "programa travou, tente de novo em alguns segundos."}
            log.info("login: %s em %s", name, sender_ip)
            self.cancel_probe(name)
            return {"ok": True}

        if kind == p.LOGOUT:
            self.db.logout(name)
            log.info("logout: %s", name)
            return {"ok": True}

        if kind == p.HEARTBEAT:
            if not self.db.touch(name):
                return {"ok": False, "error": "você não está online (logout forçado?)"}
            log.debug("heartbeat: %s", name)
            return {"ok": True}

        if kind == p.RECONNECT:
            if not self.db.touch(name, sender_ip, int(req["tcp_port"]), int(req["udp_port"])):
                return {"ok": False, "error": "você não está online (logout forçado?)"}
            log.info("reconexão: %s", name)
            self.cancel_probe(name)
            return {"ok": True}

        if kind == p.LOOKUP:
            address = self.db.address(req["target"])
            if address is None:
                return {"ok": False, "error": f"{req['target']} está offline"}
            ip, tcp_port, _ = address
            return {"ok": True, "ip": ip, "tcp_port": tcp_port}

        if kind == p.LIST_USERS:
            return {"ok": True, "users": self.db.users()}

        if kind == p.REPORT_FAILURE:
            log.info("aviso de falha: %s não alcança %s", name, req["target"])
            self.start_probe(req["target"], f"aviso de falha de {name}")
            return {"ok": True}   # responde já; a sondagem roda em segundo plano

        return {"ok": False, "error": f"tipo desconhecido: {kind}"}

    # ---- presença: vigia e sondagem (ADR 0002) ------------------------------

    def watch(self):
        """Thread vigia: sonda quem está há tempo demais sem heartbeat."""
        while self.running:
            time.sleep(self.watch_interval)
            for name in self.db.stale(self.heartbeat_deadline):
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
                self.sock.sendto(p.encode({"type": p.PROBE}), (ip, udp_port))
                log.info("sondagem de %s: tentativa %d/%d", name, attempt, self.probe_attempts)
                if alive.wait(self.probe_timeout):
                    log.info("sondagem de %s: está vivo", name)
                    return
            self.db.logout(name)
            log.warning("logout forçado: %s não respondeu", name)
        except OSError:
            pass
        finally:
            with self.probes_lock:
                del self.probes[name]


# ===========================================================================

def main():
    parser = argparse.ArgumentParser(description="Supernó do SDzap")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--db", default="sdzap.db")
    parser.add_argument("--demo", action="store_true",
                        help="tempos curtos: sondagem após 20 s sem heartbeat")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, datefmt="%H:%M:%S",
                        format="%(asctime)s %(message)s")
    timing = {"heartbeat_deadline": 20, "watch_interval": 5} if args.demo else {}
    server = Supernode(Database(args.db), args.port, **timing)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
