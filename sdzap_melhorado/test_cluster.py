"""Testes do SDzap com cluster de supernós (em localhost, sem interface gráfica).

    python -m unittest -v test_cluster
"""
import os
import socket
import tempfile
import threading
import time
import unittest

import protocol as p
import security
import supernode as sn
from cluster import Node, ConsistentHashRing
from supernode import Database, Supernode


def free_udp_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def ask(address, message, timeout=1.0):
    """Uma requisição UDP de cliente: envia e devolve a resposta decodificada."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(p.encode(message), address)
        return p.decode(client.recvfrom(p.MAX_DATAGRAM)[0])


def wait_until(condition, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


class Cluster:
    """Sobe N supernós em threads, cada um com o seu banco num diretório temporário."""

    def __init__(self, n, **options):
        self.tmp = tempfile.TemporaryDirectory()
        ports = [free_udp_port() for _ in range(n)]
        self.nodes = [Node(f"sn{i+1}", "127.0.0.1", port) for i, port in enumerate(ports)]
        self.options = options
        self.servers = [None] * n
        self.ids = {}                       # nome -> security.Identity
        for i in range(n):
            self.start(i)

    def start(self, i):
        node = self.nodes[i]
        server = Supernode(Database(os.path.join(self.tmp.name, f"{node.node_id}.db")),
                           node.port, host="127.0.0.1", node_id=node.node_id,
                           cluster_nodes=self.nodes, **self.options)
        self.servers[i] = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
        time.sleep(0.1)
        return server

    def stop(self, i):
        self.servers[i].stop()
        self.servers[i].db.close()

    def close(self):
        for server in self.servers:
            if server.running:
                server.stop()
            server.db.close()
        self.tmp.cleanup()

    # ---- cliente assinado -------------------------------------------------------

    def identity(self, name):
        if name not in self.ids:
            self.ids[name] = security.Identity.generate(name)
        return self.ids[name]

    def ask(self, i, name, kind, **fields):
        """Requisição assinada por `name` ao supernó i."""
        message = self.identity(name).sign({"type": kind, "name": name, **fields})
        return ask(self.nodes[i].address, message)

    def login(self, i, name, port=34567):
        return self.ask(i, name, p.LOGIN, tcp_port=port, udp_port=port + 1,
                        **self.identity(name).public_keys())


class HashRingTests(unittest.TestCase):

    def test_hash_ring_is_deterministic_and_uses_all_nodes(self):
        nodes = [Node("sn1", "127.0.0.1", 5000), Node("sn2", "127.0.0.1", 5001),
                 Node("sn3", "127.0.0.1", 5002)]
        ring = ConsistentHashRing(nodes)
        self.assertEqual(ring.owner("alice").node_id, ring.owner("alice").node_id)
        owners = {ring.owner(f"user-{i}").node_id for i in range(300)}
        self.assertEqual(owners, {"sn1", "sn2", "sn3"})

    def test_removing_a_node_only_moves_its_keys(self):
        nodes = [Node(f"sn{i}", "127.0.0.1", 5000 + i) for i in (1, 2, 3)]
        full, reduced = ConsistentHashRing(nodes), ConsistentHashRing(nodes[:2])
        for i in range(1000):
            before = full.owner(f"user-{i}").node_id
            if before != "sn3":
                self.assertEqual(before, reduced.owner(f"user-{i}").node_id)


class ClusterTests(unittest.TestCase):

    def setUp(self):
        self.cluster = Cluster(3, watch_interval=3600)

    def tearDown(self):
        self.cluster.close()

    def test_presence_is_replicated_to_the_other_supernodes(self):
        self.assertTrue(self.cluster.login(0, "alice")["ok"])
        for server in self.cluster.servers[1:]:
            self.assertTrue(wait_until(lambda: server.db.address("alice") is not None))

    def test_logout_is_replicated(self):
        self.cluster.login(0, "alice")
        # O logout vai para sn2: espera a réplica do login (com a chave) chegar a todos.
        for server in self.cluster.servers:
            self.assertTrue(wait_until(lambda: server.db.address("alice")))
        self.assertTrue(self.cluster.ask(1, "alice", p.LOGOUT)["ok"])
        self.assertTrue(wait_until(lambda: self.cluster.servers[0].db.address("alice") is None))
        self.assertTrue(wait_until(lambda: self.cluster.servers[2].db.address("alice") is None))

    def test_idle_cluster_does_not_loop_replies(self):
        """Mensagens internas não têm resposta: nada de pingue-pongue entre supernós."""
        time.sleep(3 * sn.CLUSTER_HEARTBEAT_INTERVAL)
        for server in self.cluster.servers:
            # Em 6 s: ~3 heartbeats de cada um dos 2 vizinhos + o pedido de sincronização.
            self.assertLess(server.stats["received"], 20, server.stats)

    def test_old_replica_does_not_undo_newer_logout(self):
        db = self.cluster.servers[0].db
        db.apply_replica({"name": "bob", "ip": "10.0.0.1", "tcp_port": 1, "udp_port": 2,
                          "online": False, "version": 200.0})
        self.assertFalse(db.apply_replica({"name": "bob", "ip": "10.0.0.1", "tcp_port": 1,
                                           "udp_port": 2, "online": True, "version": 100.0}))
        self.assertIsNone(db.address("bob"))

    def test_versions_always_increase_even_within_the_same_clock_tick(self):
        """Regressão: no Windows, login e logout no mesmo tique do relógio empatavam."""
        db = self.cluster.servers[0].db
        first = db.login("frank", "10.0.0.1", 1, 2, "k", "d")["version"]
        second = db.logout("frank")["version"]
        third = db.login("frank", "10.0.0.1", 1, 2, "k", "d")["version"]
        self.assertLess(first, second)
        self.assertLess(second, third)

    def test_restarted_supernode_recovers_the_directory(self):
        self.cluster.stop(2)
        for i in range(5):
            self.cluster.login(i % 2, f"user{i}", port=40000 + 2 * i)
        server = self.cluster.start(2)
        self.assertTrue(wait_until(lambda: all(server.db.address(f"user{i}") for i in range(5))))

    def test_forced_logout_is_replicated(self):
        self.cluster.login(0, "carol")
        self.assertTrue(wait_until(lambda: self.cluster.servers[1].db.address("carol")))
        server = self.cluster.servers[0]
        server.probe_timeout, server.probe_attempts = 0.1, 1
        server.start_probe("carol", "teste")      # ninguém escuta na porta UDP: logout forçado
        self.assertTrue(wait_until(lambda: self.cluster.servers[1].db.address("carol") is None))

    def test_reconnect_at_another_node_cancels_the_probe(self):
        self.cluster.login(0, "dave")
        self.assertTrue(wait_until(lambda: self.cluster.servers[1].db.keys("dave")))
        server = self.cluster.servers[0]
        server.probe_timeout, server.probe_attempts = 1.0, 1
        server.start_probe("dave", "teste")
        self.cluster.ask(1, "dave", p.RECONNECT, tcp_port=34567, udp_port=34568)
        time.sleep(1.3)
        self.assertIsNotNone(server.db.address("dave"))

    def test_survivors_take_over_the_watch_of_a_failed_node(self):
        self.cluster.stop(2)
        time.sleep(sn.CLUSTER_NODE_TIMEOUT + 0.5)
        survivors = self.cluster.servers[:2]
        dead_node_keys = [f"u{i}" for i in range(200)
                          if ConsistentHashRing(self.cluster.nodes).owner(f"u{i}").node_id == "sn3"]
        self.assertTrue(dead_node_keys)
        for name in dead_node_keys:
            self.assertEqual(sum(s.responsible(name) for s in survivors), 1, name)


class AuthTests(unittest.TestCase):

    def setUp(self):
        self.cluster = Cluster(2, watch_interval=3600)

    def tearDown(self):
        self.cluster.close()

    def test_unsigned_request_is_rejected(self):
        self.cluster.login(0, "alice")
        reply = ask(self.cluster.nodes[0].address, {"type": p.LOGOUT, "name": "alice"})
        self.assertFalse(reply["ok"])
        self.assertIsNotNone(self.cluster.servers[0].db.address("alice"))

    def test_another_key_cannot_take_a_registered_name(self):
        self.cluster.login(0, "alice")
        self.cluster.ask(0, "alice", p.LOGOUT)
        impostor = security.Identity.generate("alice")
        message = impostor.sign({"type": p.LOGIN, "name": "alice", "tcp_port": 1, "udp_port": 2,
                                 **impostor.public_keys()})
        for i in (0, 1):                    # nem no outro supernó, que recebeu a réplica
            self.assertTrue(wait_until(lambda: self.cluster.servers[i].db.keys("alice")))
            self.assertFalse(ask(self.cluster.nodes[i].address, message)["ok"])

    def test_tampered_request_is_rejected(self):
        self.cluster.login(0, "alice")
        message = self.cluster.identity("alice").sign({"type": p.LOOKUP, "name": "alice",
                                                       "target": "alice"})
        message["target"] = "bob"
        self.assertIn("assinatura", ask(self.cluster.nodes[0].address, message)["error"])

    def test_expired_request_is_rejected(self):
        self.cluster.login(0, "alice")
        identity = self.cluster.identity("alice")
        message = {"type": p.LIST_USERS, "name": "alice",
                   "ts": time.time() - 2 * security.AUTH_WINDOW, "nonce": "ab"}
        message["sig"] = security.b64(identity.sign_key.sign(security.canonical(message)))
        self.assertIn("expirada", ask(self.cluster.nodes[0].address, message)["error"])

    def test_retransmission_gets_the_same_reply_without_running_again(self):
        self.cluster.login(0, "alice")
        message = self.cluster.identity("alice").sign({"type": p.LOGOUT, "name": "alice"})
        self.assertTrue(ask(self.cluster.nodes[0].address, message)["ok"])
        self.cluster.login(0, "alice")      # entra de novo
        self.assertTrue(ask(self.cluster.nodes[0].address, message)["ok"])   # repetição
        self.assertIsNotNone(self.cluster.servers[0].db.address("alice"))  # não saiu

    def test_replay_after_the_retransmission_window_is_rejected(self):
        self.cluster.login(0, "alice")
        server = self.cluster.servers[0]
        message = self.cluster.identity("alice").sign({"type": p.LIST_USERS, "name": "alice"})
        self.assertTrue(ask(self.cluster.nodes[0].address, message)["ok"])
        with server.replies_lock:              # simula o fim da janela de retransmissão
            server.replies.clear()
        self.assertIn("repetida", ask(self.cluster.nodes[0].address, message)["error"])

    def test_nonce_memory_stays_cheap_under_load(self):
        self.cluster.login(0, "alice")
        server = self.cluster.servers[0]
        identity = self.cluster.identity("alice")
        started = time.perf_counter()
        for _ in range(3000):
            server.authenticated(identity.sign({"type": p.LIST_USERS, "name": "alice"}), "127.0.0.1")
        per_request = (time.perf_counter() - started) / 3000
        self.assertLess(per_request, 0.002)    # sem varredura do cache a cada requisição


class StoredMessageTests(unittest.TestCase):

    def setUp(self):
        self.cluster = Cluster(3, watch_interval=3600)
        for name in ("alice", "bob"):
            self.cluster.login(0, name, port=35000 if name == "alice" else 35002)
        self.cluster.ask(0, "bob", p.LOGOUT)
        self.assertTrue(wait_until(lambda: all(s.db.keys("bob") for s in self.cluster.servers)))

    def tearDown(self):
        self.cluster.close()

    def store(self, i, n=1):
        alice, bob = self.cluster.identity("alice"), self.cluster.identity("bob")
        ids = []
        for k in range(n):
            msg_id = f"m{k}"
            sealed = alice.encrypt(bob.public_keys()["dh_pub"], "alice", "bob", msg_id, f"segredo {k}")
            self.assertTrue(self.cluster.ask(i, "alice", p.STORE_MESSAGE, target="bob", msg_id=msg_id,
                                             nonce_msg=sealed["nonce"], ct=sealed["ct"])["ok"])
            ids.append(msg_id)
        return ids

    def test_message_survives_the_failure_of_the_node_that_stored_it(self):
        self.store(0, n=3)
        self.assertTrue(wait_until(lambda: len(self.cluster.servers[2].db.pending("bob", 10**6)[0]) == 3))
        self.cluster.stop(0)
        reply = self.cluster.ask(2, "bob", p.FETCH_MESSAGES)
        self.assertEqual([m["msg_id"] for m in reply["messages"]], ["m0", "m1", "m2"])
        alice_dh = self.cluster.identity("alice").public_keys()["dh_pub"]
        m = reply["messages"][1]
        text = self.cluster.identity("bob").decrypt(alice_dh, "alice", "bob", m["msg_id"],
                                                    m["nonce"], m["ct"])
        self.assertEqual(text, "segredo 1")

    def test_ack_is_replicated_and_messages_are_not_delivered_twice(self):
        ids = self.store(1, n=2)
        self.assertTrue(wait_until(lambda: len(self.cluster.servers[0].db.pending("bob", 10**6)[0]) == 2))
        self.cluster.ask(1, "bob", p.ACK_MESSAGES, ids=ids)
        for server in self.cluster.servers:
            self.assertTrue(wait_until(lambda: server.db.pending("bob", 10**6)[0] == []))

    def test_only_the_target_can_fetch_and_ack(self):
        self.store(0)
        self.assertEqual(self.cluster.ask(0, "alice", p.FETCH_MESSAGES)["messages"], [])
        self.cluster.ask(0, "alice", p.ACK_MESSAGES, ids=["m0"])
        self.assertEqual(len(self.cluster.ask(0, "bob", p.FETCH_MESSAGES)["messages"]), 1)

    def test_supernode_databases_have_no_plaintext(self):
        self.store(0, n=2)
        time.sleep(0.3)
        for i, server in enumerate(self.cluster.servers):
            path = os.path.join(self.cluster.tmp.name, f"sn{i+1}.db")
            with open(path, "rb") as f:
                self.assertNotIn(b"segredo", f.read())

    def test_new_supernode_receives_stored_messages_in_the_sync(self):
        self.cluster.stop(2)
        self.store(0, n=2)
        server = self.cluster.start(2)
        self.assertTrue(wait_until(lambda: len(server.db.pending("bob", 10**6)[0]) == 2))


class PeerTests(unittest.TestCase):
    """Dois peers de verdade (classe Network do peer.py, sem a janela)."""

    def setUp(self):
        from peer import Network
        self.Network = Network
        self.cluster = Cluster(3, watch_interval=3600)
        self.keys = tempfile.TemporaryDirectory()
        self.nets = []

    def tearDown(self):
        for net in self.nets:
            net.running = False
            net.tcp.close()
            net.udp.close()
        self.cluster.close()
        self.keys.cleanup()

    def peer(self, name, password="senha123", **options):
        net = self.Network(list(self.cluster.nodes), keys_dir=self.keys.name, **options)
        self.nets.append(net)
        net.login(name, password)
        return net

    def next_message(self, net, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            while not net.events.empty():
                event = net.events.get()
                if event[0] == "message":
                    return event[1:]
            time.sleep(0.02)
        self.fail("nenhuma mensagem chegou")

    def test_online_message_is_delivered_directly_and_decrypted(self):
        alice, bob = self.peer("alice"), self.peer("bob")
        self.assertEqual(alice.send("bob", "oi, bob"), "entregue")
        self.assertEqual(self.next_message(bob), ("alice", "oi, bob", False))

    def test_offline_message_is_stored_and_delivered_at_next_login(self):
        alice, bob = self.peer("alice"), self.peer("bob")
        bob.logout()
        self.assertEqual(alice.send("bob", "chegou enquanto você estava fora"), "guardada")
        bob_again = self.peer("bob")
        self.assertEqual(self.next_message(bob_again),
                         ("alice", "chegou enquanto você estava fora", True))

    def test_wrong_password_does_not_open_the_keys(self):
        from peer import NetworkError
        net = self.peer("alice")
        net.logout()
        with self.assertRaises(NetworkError):
            self.peer("alice", password="outra")

    def test_peer_skips_a_failed_supernode_after_the_first_timeout(self):
        net = self.peer("erin", udp_timeout=0.3)
        owner = net.ring.owner("erin")
        self.cluster.stop(self.cluster.nodes.index(owner))
        # Nó travado (ou máquina fora da rede): a porta existe, mas ninguém
        # responde. Uma porta fechada em localhost falharia na hora (ICMP).
        hung = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        hung.bind(owner.address)
        self.addCleanup(hung.close)
        started = time.perf_counter()
        net.request(p.HEARTBEAT)
        first = time.perf_counter() - started
        started = time.perf_counter()
        net.request(p.LIST_USERS)
        second = time.perf_counter() - started
        self.assertGreater(first, 0.5)        # pagou 2 timeouts do nó caído
        self.assertLess(second, 0.25)         # foi direto a um nó vivo


if __name__ == "__main__":
    unittest.main()
