#!/usr/bin/env python3
"""
experimentos.py: experimentos do artigo, comparando duas versões do supernó.

  original  ../original/supernode.py                  (1 supernó, código base do SDzap)
  multi     ./supernode.py                             (3 supernós, esta pasta)

Cada execução sobe supernós novos (processos separados, bancos novos num
diretório temporário) em 127.0.0.1 e grava CSVs em resultados/.

  python experimentos.py ocioso        # E1: tráfego e CPU com o cluster parado
  python experimentos.py desempenho    # E2: LIST_USERS e LOOKUP, 10/50/100 usuários
  python experimentos.py travamento    # E3: um supernó trava no meio da carga
  python experimentos.py reinicio      # E4: o diretório de um supernó que reinicia (só multi)
  python experimentos.py offline       # E5: mensagens para quem está offline
  python experimentos.py cripto        # E6: custo de assinar, verificar, cifrar e decifrar
  python experimentos.py todos

Requer psutil (CPU e memória dos supernós; suspender um processo no E3).
"""
import argparse
import concurrent.futures
import csv
import json
import math
import os
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import shutil

import psutil

import security
from cluster import ConsistentHashRing, Node

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = {
    # Código base: ../original no repositório; ../SDP2Pzap_v2/SDP2Pzap_v2 na pasta de trabalho.
    "original": next(p for p in (os.path.join(ROOT, "original", "supernode.py"),
                                 os.path.join(ROOT, "SDP2Pzap_v2", "SDP2Pzap_v2", "supernode.py"))
                     if os.path.exists(p)),
    "multi": os.path.join(HERE, "supernode.py"),
}
OUT = os.path.join(HERE, "resultados")
BASE_PORT = 7100
MAX_DATAGRAM = 65507

# Na versão multi toda requisição de peer é assinada (Ed25519). O cliente de
# carga guarda uma identidade por nome e assina como o peer.py faria.
SIGNING = {"on": False}
IDENTITIES = {}


# ===========================================================================
# Supernós em processos separados
# ===========================================================================

class Deployment:
    """Sobe 1 (original) ou 3 supernós de uma versão; cada um é um processo."""

    def __init__(self, version: str, tmp: str, port: int = BASE_PORT):
        self.version = version
        self.tmp = tmp
        n = 1 if version == "original" else 3
        self.nodes = [Node(f"sn{i+1}", "127.0.0.1", port + i) for i in range(n)]
        self.procs = [None] * n
        self.logs = [os.path.join(tmp, f"{version}_{node.node_id}.log") for node in self.nodes]
        for i in range(n):
            self.start(i)
        time.sleep(1.5)                     # sobe, faz bind e troca os primeiros heartbeats
        SIGNING["on"] = version == "multi"
        IDENTITIES.clear()
        if SIGNING["on"]:
            register(self, ["__bench__"])   # o cliente de carga também precisa de nome
            time.sleep(0.3)

    def command(self, i):
        node = self.nodes[i]
        cmd = [sys.executable, "-u", SCRIPTS[self.version], "--port", str(node.port),
               "--db", os.path.join(self.tmp, f"{self.version}_{node.node_id}.db")]
        if self.version != "original":
            others = ",".join(f"{o.node_id}={o.host}:{o.port}" for o in self.nodes if o != node)
            cmd += ["--node-id", node.node_id, "--cluster", others]
        return cmd

    def start(self, i):
        log = open(self.logs[i], "a", encoding="utf-8")
        self.procs[i] = subprocess.Popen(self.command(i), cwd=self.tmp, stdout=log,
                                         stderr=subprocess.STDOUT)
        log.close()

    def kill(self, i):
        self.procs[i].kill()
        self.procs[i].wait()

    def pids(self):
        return [p.pid for p in self.procs if p and p.poll() is None]

    def close(self):
        for proc in self.procs:
            if proc and proc.poll() is None:
                proc.kill()
                proc.wait()


def server_usage(pids):
    """(CPU em segundos, RSS em MB) somados dos processos."""
    cpu = rss = 0.0
    for pid in pids:
        try:
            proc = psutil.Process(pid)
            times = proc.cpu_times()
            cpu += times.user + times.system
            rss += proc.memory_info().rss / 2**20
        except psutil.Error:
            pass
    return cpu, rss


# ===========================================================================
# Cliente UDP
# ===========================================================================

def request(address, payload, timeout=2.0):
    """Uma requisição, uma tentativa. Devolve a resposta ou levanta exceção."""
    if SIGNING["on"] and "name" in payload:
        identity = IDENTITIES.setdefault(payload["name"], security.Identity.generate(payload["name"]))
        if payload["type"] == "login":
            payload = {**payload, **identity.public_keys()}
        payload = identity.sign(payload)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(json.dumps(payload).encode("utf-8"), address)
        reply = json.loads(sock.recvfrom(MAX_DATAGRAM)[0].decode("utf-8"))
    if not reply.get("ok"):
        raise RuntimeError(reply.get("error", "recusada"))
    return reply


def percentile(values, fraction):
    if not values:
        return 0.0
    values = sorted(values)
    pos = (len(values) - 1) * fraction
    lo, hi = math.floor(pos), math.ceil(pos)
    return values[lo] if lo == hi else values[lo] * (hi - pos) + values[hi] * (pos - lo)


def register(dep, names):
    """LOGIN de cada nome, distribuído entre os supernós em rodízio."""
    for i, name in enumerate(names):
        node = dep.nodes[i % len(dep.nodes)]
        request(node.address, {"type": "login", "name": name,
                               "tcp_port": 20000 + i, "udp_port": 30000 + i})


def write_csv(name, rows):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"-> {path}")


def fmt(row):
    return ", ".join(f"{k}={v:.3f}" if isinstance(v, float) else f"{k}={v}" for k, v in row.items())


# ===========================================================================
# E1: cluster ocioso
# ===========================================================================

def idle(args):
    rows = []
    for version in ("original", "multi"):
        for rep in range(1, args.reps + 1):
            with tempfile.TemporaryDirectory() as tmp:
                dep = Deployment(version, tmp)
                try:
                    cpu0, _ = server_usage(dep.pids())
                    stats0 = packet_stats(dep)
                    time.sleep(args.seconds)
                    cpu1, rss = server_usage(dep.pids())
                    stats1 = packet_stats(dep)
                finally:
                    dep.close()
            # 1 supernó: não há tráfego de cluster (e o original não tem contadores).
            packets = stats1 - stats0 if version == "multi" else 0
            row = {"version": version, "rep": rep, "nodes": len(dep.nodes),
                   "seconds": args.seconds, "packets_received": packets,
                   "packets_per_s_per_node": packets / args.seconds / len(dep.nodes),
                   "server_cpu_s": cpu1 - cpu0,
                   "server_cpu_pct_per_node": (cpu1 - cpu0) / args.seconds / len(dep.nodes) * 100,
                   "server_rss_mb": rss}
            rows.append(row)
            print(fmt(row))
    write_csv("e1_ocioso.csv", rows)


def packet_stats(dep):
    """Soma de pacotes recebidos (só a versão multi responde a _stats)."""
    if dep.version != "multi":
        return 0
    total = 0
    for node in dep.nodes:
        reply = request(node.address, {"type": "_stats"})
        total += reply["received"]
    # As próprias consultas _stats também contam como recebidas.
    return total - len(dep.nodes)


# ===========================================================================
# E2: desempenho
# ===========================================================================

def performance(args):
    rows = []
    for rep in range(1, args.reps + 1):
        for version in ("original", "multi"):
            with tempfile.TemporaryDirectory() as tmp:
                dep = Deployment(version, tmp)
                try:
                    rows += perf_run(dep, rep, args)
                finally:
                    dep.close()
    write_csv("e2_desempenho.csv", rows)


def perf_run(dep, rep, args):
    rows, names = [], []
    prefix = f"bench_{uuid.uuid4().hex[:6]}"
    for users in args.users:
        new = [f"{prefix}_{i:04d}" for i in range(len(names), users)]
        register(dep, new)
        names += new
        time.sleep(1.0)                     # replicação assíncrona entre supernós
        ops = ["LIST_USERS"] * args.requests + ["LOOKUP"] * args.requests
        random.Random(rep).shuffle(ops)

        def one(i):
            node = dep.nodes[i % len(dep.nodes)]
            if ops[i] == "LIST_USERS":
                payload = {"type": "list_users", "name": "__bench__"}
            else:
                payload = {"type": "lookup", "name": "__bench__", "target": names[i % len(names)]}
            started = time.perf_counter()
            try:
                request(node.address, payload)
                ok = True
            except Exception:
                ok = False
            return ops[i], ok, (time.perf_counter() - started) * 1000

        cpu0, _ = server_usage(dep.pids())
        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            results = list(pool.map(one, range(len(ops))))
        wall = time.perf_counter() - started
        cpu1, rss = server_usage(dep.pids())

        for op in ("LIST_USERS", "LOOKUP"):
            lat = [ms for kind, ok, ms in results if kind == op and ok]
            row = {"version": dep.version, "nodes": len(dep.nodes), "rep": rep, "users": users,
                   "operation": op, "requests": args.requests, "concurrency": args.concurrency,
                   "successes": len(lat), "success_rate_pct": len(lat) / args.requests * 100,
                   "latency_avg_ms": statistics.fmean(lat) if lat else 0.0,
                   "latency_median_ms": statistics.median(lat) if lat else 0.0,
                   "latency_p95_ms": percentile(lat, .95),
                   "throughput_total_ops_s": sum(ok for _, ok, _ in results) / wall,
                   "scenario_wall_s": wall,
                   "server_cpu_s": cpu1 - cpu0, "server_rss_mb": rss}
            rows.append(row)
            print(fmt(row))
    return rows


# ===========================================================================
# E3: um supernó trava no meio da carga
# ===========================================================================

def freeze(args):
    rows, summary = [], []
    for version in ("original", "multi"):
        for rep in range(1, args.reps + 1):
            with tempfile.TemporaryDirectory() as tmp:
                dep = Deployment(version, tmp)
                try:
                    timeline, stats = freeze_run(dep, rep, args)
                finally:
                    dep.close()
                    save_logs(dep, f"e3_{version}_rep{rep}")
            rows += timeline
            summary += stats
            for row in stats:
                print(fmt(row))
    write_csv("e3_travamento_linha_do_tempo.csv", rows)
    write_csv("e3_travamento_resumo.csv", summary)


def freeze_run(dep, rep, args):
    """
    Carga contínua de LOOKUP com um cliente que imita o peer.py de cada versão
    (tenta o dono do usuário no anel e, se ele não responder, os outros nós;
    no original há um só supernó). Um supernó é suspenso (processo congelado:
    não responde nem devolve erro, como uma máquina travada) e depois
    retomado: sn2 na versão multi, o único supernó no original.
    """
    names = [f"u{i:04d}" for i in range(args.freeze_users)]
    register(dep, names)
    time.sleep(1.0)
    ring = ConsistentHashRing(dep.nodes)
    frozen_index = 1 if len(dep.nodes) > 1 else 0
    frozen_id = dep.nodes[frozen_index].node_id
    frozen = psutil.Process(dep.procs[frozen_index].pid)
    suspect_until = {}
    timeout, attempts, suspect_period = 1.0, 2, 10.0   # protocol.py e peer.py
    stop = threading.Event()
    results = []
    lock = threading.Lock()
    t0 = time.perf_counter()

    def peer_request(target):
        owner = ring.owner(target)
        ordered = [owner] + [n for n in dep.nodes if n.node_id != owner.node_id]
        if len(ordered) > 1:
            now = time.monotonic()
            ordered.sort(key=lambda n: suspect_until.get(n.node_id, 0) > now)
        for node in ordered:
            for _ in range(attempts):
                try:
                    request(node.address, {"type": "lookup", "name": "__bench__",
                                           "target": target}, timeout)
                    suspect_until.pop(node.node_id, None)
                    return node.node_id
                except (OSError, ValueError):
                    continue
            suspect_until[node.node_id] = time.monotonic() + suspect_period
        raise RuntimeError("nenhum supernó respondeu")

    def worker(seed):
        rnd = random.Random(seed)
        while not stop.is_set():
            target = rnd.choice(names)
            started = time.perf_counter()
            try:
                served_by = peer_request(target)
                ok = True
            except Exception:
                served_by, ok = "", False
            ended = time.perf_counter()
            with lock:
                results.append((started - t0, ended - t0, ok, (ended - started) * 1000,
                                ring.owner(target).node_id == frozen_id, served_by))

    threads = [threading.Thread(target=worker, args=(rep * 100 + i,)) for i in range(args.concurrency)]
    for t in threads:
        t.start()
    time.sleep(args.freeze_at)
    frozen.suspend()
    time.sleep(args.freeze_for)
    frozen.resume()
    time.sleep(args.duration - args.freeze_at - args.freeze_for)
    stop.set()
    for t in threads:
        t.join()

    timeline = []
    for second in range(int(args.duration)):
        done = [r for r in results if second <= r[1] < second + 1]
        lat = [r[3] for r in done if r[2]]
        timeline.append({"version": dep.version, "rep": rep, "second": second,
                         "phase": phase(second, args),
                         "completed_ok": len(lat), "failed": sum(1 for r in done if not r[2]),
                         "latency_avg_ms": statistics.fmean(lat) if lat else 0.0,
                         "latency_p95_ms": percentile(lat, .95)})
    stats = []
    for name, lo, hi in (("antes", 0, args.freeze_at),
                         ("travado", args.freeze_at, args.freeze_at + args.freeze_for),
                         ("depois", args.freeze_at + args.freeze_for, args.duration)):
        done = [r for r in results if lo <= r[0] < hi and r[1] <= args.duration]
        for group, keep in (("todos", lambda r: True), ("dono_travado", lambda r: r[4]),
                            ("dono_outro", lambda r: not r[4])):
            subset = [r for r in done if keep(r)]
            lat = [r[3] for r in subset if r[2]]
            stats.append({"version": dep.version, "rep": rep, "phase": name, "group": group,
                          "requests": len(subset), "successes": len(lat),
                          "success_rate_pct": len(lat) / len(subset) * 100 if subset else 0.0,
                          "throughput_ok_s": len(lat) / (hi - lo),
                          "latency_avg_ms": statistics.fmean(lat) if lat else 0.0,
                          "latency_median_ms": statistics.median(lat) if lat else 0.0,
                          "latency_p95_ms": percentile(lat, .95)})
    return timeline, stats


def save_logs(dep, prefix):
    """Guarda os logs dos supernós em resultados/logs (evidência do que aconteceu)."""
    folder = os.path.join(OUT, "logs")
    os.makedirs(folder, exist_ok=True)
    for node, path in zip(dep.nodes, dep.logs):
        shutil.copy(path, os.path.join(folder, f"{prefix}_{node.node_id}.log"))


def phase(second, args):
    if second < args.freeze_at:
        return "antes"
    if second < args.freeze_at + args.freeze_for:
        return "travado"
    return "depois"


# ===========================================================================
# E4: um supernó reinicia depois de perder alterações
# ===========================================================================

def restart(args):
    rows = []
    for version in ("multi",):
        for rep in range(1, args.reps + 1):
            with tempfile.TemporaryDirectory() as tmp:
                dep = Deployment(version, tmp)
                try:
                    row = restart_run(dep, rep, args)
                finally:
                    dep.close()
            rows.append(row)
            print(fmt(row))
    write_csv("e4_reinicio.csv", rows)


def restart_run(dep, rep, args):
    """
    100 usuários entram; sn3 cai (kill); durante a queda, 20 saem e 20 novos
    entram por sn1/sn2; sn3 volta com o mesmo banco. Compara o diretório de
    sn3 com o de sn1 logo depois do retorno.
    """
    n, k = args.freeze_users, args.changed
    first = [f"a{i:04d}" for i in range(n)]
    register(dep, first)
    time.sleep(1.0)
    dep.kill(2)
    for i, name in enumerate(first[:k]):
        node = dep.nodes[i % 2]
        request(node.address, {"type": "logout", "name": name})
    newcomers = [f"b{i:04d}" for i in range(k)]
    for i, name in enumerate(newcomers):
        node = dep.nodes[i % 2]
        request(node.address, {"type": "login", "name": name,
                               "tcp_port": 21000 + i, "udp_port": 31000 + i})
    time.sleep(1.0)
    dep.start(2)
    started = time.perf_counter()
    reference = dict(map(tuple, request(dep.nodes[0].address,
                                        {"type": "list_users", "name": "__bench__"})["users"]))
    converged_at, diff = None, None
    while time.perf_counter() - started < args.restart_wait:
        try:
            view = dict(map(tuple, request(dep.nodes[2].address,
                                           {"type": "list_users", "name": "__bench__"},
                                           timeout=0.5)["users"]))
        except (OSError, ValueError, RuntimeError):
            time.sleep(0.05)
            continue
        diff = sum(1 for name in reference if view.get(name) != reference[name])
        if diff == 0 and converged_at is None:
            converged_at = time.perf_counter() - started
            break
        time.sleep(0.05)
    return {"version": dep.version, "rep": rep, "users_total": len(reference),
            "changed_while_down": 2 * k, "divergent_entries": diff,
            "converged": converged_at is not None,
            "convergence_s": converged_at if converged_at is not None else "",
            "observed_for_s": args.restart_wait}


# ===========================================================================
# E5: mensagens para quem está offline
# ===========================================================================

def offline(args):
    rows = []
    for version in ("original", "multi"):
        for rep in range(1, args.reps + 1):
            with tempfile.TemporaryDirectory() as tmp:
                dep = Deployment(version, tmp)
                try:
                    row = offline_run(dep, rep, args)
                finally:
                    dep.close()
            rows.append(row)
            print(fmt(row))
    write_csv("e5_offline.csv", rows)


def offline_run(dep, rep, args):
    """
    bob entra e sai; alice envia N mensagens para ele, como o peer.py de cada
    versão faria. No original, o lookup diz que bob está offline e a mensagem
    se perde. Na versão multi, alice cifra e guarda no supernó dono de bob;
    esse supernó é derrubado (kill) antes de bob voltar, e bob busca as
    mensagens em outro supernó.
    """
    n = args.offline_messages
    register(dep, ["alice", "bob"])
    time.sleep(0.5)
    ring = ConsistentHashRing(dep.nodes)
    owner = dep.nodes.index(ring.owner("bob"))
    request(dep.nodes[owner].address, {"type": "logout", "name": "bob"})
    time.sleep(0.5)
    stored = 0
    for k in range(n):
        try:
            info = request(dep.nodes[owner].address,
                           {"type": "lookup", "name": "alice", "target": "bob"})
        except RuntimeError:
            continue                        # original: "bob está offline", perde a mensagem
        if dep.version != "multi" or info.get("online"):
            continue
        msg_id = f"m{k:04d}"
        sealed = IDENTITIES["alice"].encrypt(info["dh_pub"], "alice", "bob", msg_id, f"mensagem {k}")
        request(dep.nodes[owner].address, {"type": "store_message", "name": "alice", "target": "bob",
                                           "msg_id": msg_id, "nonce_msg": sealed["nonce"],
                                           "ct": sealed["ct"]})
        stored += 1
    time.sleep(1.0)                         # replicação assíncrona
    delivered, fetch_s, other = 0, 0.0, owner
    if dep.version == "multi":
        dep.kill(owner)
        other = (owner + 1) % len(dep.nodes)
        address = dep.nodes[other].address
        request(address, {"type": "login", "name": "bob", "tcp_port": 1, "udp_port": 2})
        alice_dh = IDENTITIES["alice"].public_keys()["dh_pub"]
        started = time.perf_counter()
        while True:
            reply = request(address, {"type": "fetch_messages", "name": "bob"})
            for m in reply["messages"]:
                text = IDENTITIES["bob"].decrypt(alice_dh, "alice", "bob", m["msg_id"], m["nonce"], m["ct"])
                delivered += text == f"mensagem {int(m['msg_id'][1:])}"
            if reply["messages"]:
                request(address, {"type": "ack_messages", "name": "bob",
                                  "ids": [m["msg_id"] for m in reply["messages"]]})
            if not reply["more"]:
                break
        fetch_s = time.perf_counter() - started
    return {"version": dep.version, "rep": rep, "sent": n, "stored": stored,
            "stored_node_killed": dep.version == "multi",
            "fetched_from": dep.nodes[other].node_id if dep.version == "multi" else "",
            "delivered_ok": delivered, "delivery_rate_pct": delivered / n * 100,
            "fetch_seconds": fetch_s}


# ===========================================================================
# E6: custo das operações criptográficas (microbenchmark, sem rede)
# ===========================================================================

def crypto_cost(args, n=2000):
    alice, bob = security.Identity.generate("alice"), security.Identity.generate("bob")
    keys = alice.public_keys()
    bob_dh = bob.public_keys()["dh_pub"]
    request_ = {"type": "lookup", "name": "alice", "target": "bob"}
    text = "x" * 100
    sealed = alice.encrypt(bob_dh, "alice", "bob", "m1", text)
    alice_dh = keys["dh_pub"]
    bob.decrypt(alice_dh, "alice", "bob", "m1", **sealed)        # aquece o cache da chave
    signed = alice.sign(request_)
    ops = {
        "assinar requisição (peer)": lambda: alice.sign(request_),
        "verificar assinatura (supernó)": lambda: security.verify(signed, keys["sign_pub"]),
        "cifrar 100 caracteres (peer)": lambda: alice.encrypt(bob_dh, "alice", "bob", "m1", text),
        "decifrar 100 caracteres (peer)": lambda: bob.decrypt(alice_dh, "alice", "bob", "m1", **sealed),
        "derivar chave X25519+HKDF (1ª msg)": lambda: security.Identity.generate("x")._key_for(bob_dh),
    }
    rows = []
    for rep in range(1, args.reps + 1):
        for name, op in ops.items():
            samples = []
            for _ in range(n):
                started = time.perf_counter()
                op()
                samples.append((time.perf_counter() - started) * 1e6)
            rows.append({"rep": rep, "operation": name, "n": n,
                         "mean_us": statistics.fmean(samples),
                         "median_us": statistics.median(samples),
                         "p95_us": percentile(samples, .95)})
            print(fmt(rows[-1]))
    write_csv("e6_cripto.csv", rows)


# ===========================================================================

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("experiment", choices=["ocioso", "desempenho", "travamento", "reinicio",
                                           "offline", "cripto", "todos"])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--seconds", type=float, default=30.0, help="E1: tempo ocioso")
    ap.add_argument("--users", nargs="+", type=int, default=[10, 50, 100])
    ap.add_argument("--requests", type=int, default=1000, help="E2: por operação e cenário")
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--freeze-users", type=int, default=100)
    ap.add_argument("--duration", type=float, default=30.0, help="E3: duração da carga")
    ap.add_argument("--freeze-at", type=float, default=10.0)
    ap.add_argument("--freeze-for", type=float, default=10.0)
    ap.add_argument("--changed", type=int, default=20, help="E4: saem k e entram k")
    ap.add_argument("--restart-wait", type=float, default=15.0)
    ap.add_argument("--offline-messages", type=int, default=50, help="E5: mensagens guardadas")
    args = ap.parse_args()
    run = {"ocioso": [idle], "desempenho": [performance], "travamento": [freeze],
           "reinicio": [restart], "offline": [offline], "cripto": [crypto_cost],
           "todos": [idle, performance, freeze, restart, offline, crypto_cost]}
    meta = {"python": sys.version.split()[0], "cpu": os.cpu_count(),
            "platform": sys.platform, "started": time.strftime("%Y-%m-%d %H:%M:%S"),
            "args": vars(args)}
    # Uma execução por vez: duas execuções simultâneas mandariam carga para as
    # mesmas portas e contaminariam as medições uma da outra.
    guard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        guard.bind(("127.0.0.1", BASE_PORT - 1))
    except OSError:
        sys.exit("Já há outra execução de experimentos.py rodando (porta de guarda ocupada).")
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f"meta_{args.experiment}.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    for step in run[args.experiment]:
        step(args)


if __name__ == "__main__":
    main()
