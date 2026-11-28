"""
peer.py: o programa do usuário (rede + interface Tkinter).

    python peer.py                              # supernó em 127.0.0.1:5000
    python peer.py --supernode 192.168.0.10:5000
    python peer.py --demo                       # heartbeat a cada 10 s
    python peer.py --supernodes sn1=127.0.0.1:5000,sn2=127.0.0.1:5001,sn3=127.0.0.1:5002

No login, o peer pede nome e senha. A senha abre o arquivo de chaves do
usuário (pasta chaves/); no primeiro acesso, as chaves são criadas.

O arquivo tem duas partes:

  Network  -> toda a rede, sem nada de interface. O que chega "sozinho"
              (mensagem, sondagem, perda de sessão) vira um evento na
              fila `events`.
  App      -> a janela. Só a thread principal pode mexer no Tkinter,
              então a rede roda em outras threads e a janela lê a fila
              de eventos a cada 100 ms (root.after).

Sockets do peer:
  escuta TCP  -> recebe mensagens de outros peers
  escuta UDP  -> recebe sondagens (PROBE) do supernó
  temporários -> um UDP por requisição ao supernó, um TCP por mensagem enviada
"""

import argparse
import os
import queue
import socket
import threading
import time
import uuid
import tkinter as tk
from tkinter import font, messagebox, ttk

import protocol as p
import security
from cluster import Node, ConsistentHashRing, parse_node_list

# Por quanto tempo (s) um supernó que não respondeu fica no fim da fila.
SUSPECT_PERIOD = 10.0

# Onde ficam os arquivos de chaves (um por usuário, cifrado com a senha).
KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chaves")


class NetworkError(Exception):
    """Algo deu errado na rede; a mensagem já está pronta para o usuário."""


class SupernodeDown(NetworkError):
    """O supernó não respondeu a nenhuma tentativa."""


# ===========================================================================
# Rede
# ===========================================================================

class Network:

    def __init__(self, supernode, heartbeat_interval=p.HEARTBEAT_INTERVAL,
                 udp_timeout=p.UDP_TIMEOUT, cluster_nodes=None, keys_dir=KEYS_DIR):
        # Compatibilidade: aceita o supernó único antigo ou uma lista de nós.
        if cluster_nodes:
            self.cluster_nodes = list(cluster_nodes)
        elif isinstance(supernode, list):
            self.cluster_nodes = list(supernode)
        else:
            self.cluster_nodes = [Node("sn1", supernode[0], int(supernode[1]))]
        self.ring = ConsistentHashRing(self.cluster_nodes)
        self.supernode = self.cluster_nodes[0].address
        self.suspect_until = {}                 # node_id -> instante (monotonic)
        self.heartbeat_interval = heartbeat_interval
        self.udp_timeout = udp_timeout
        self.name = None                        # preenchido no login
        self.identity = None                    # chaves do usuário (security.Identity)
        self.keys_dir = keys_dir
        self.peer_keys = {}                     # nome -> dh_pub visto na 1ª vez (TOFU)
        self.seen = set()                       # msg_id já mostrados (sem duplicatas)

        # Eventos para a interface:
        #   ("message", remetente, texto, veio_guardada?) | ("status", texto)
        #   | ("lost", motivo)
        self.events = queue.Queue()

        # Portas de escuta: porta 0 = o sistema escolhe uma livre, o que
        # permite rodar vários peers na mesma máquina.
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("0.0.0.0", 0))
        self.tcp.listen()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("0.0.0.0", 0))
        # Timeout para as threads de escuta perceberem o close(): no Linux,
        # fechar um socket não acorda quem está bloqueado nele.
        self.tcp.settimeout(0.5)
        self.udp.settimeout(0.5)
        self.running = True
        # Sinalizado = sem sessão. Encerra a thread de heartbeat e faz o peer
        # ignorar sondagens enquanto não tiver entrado.
        self.session_over = threading.Event()
        self.session_over.set()

        threading.Thread(target=self.accept_loop, daemon=True).start()
        threading.Thread(target=self.probe_loop, daemon=True).start()

    @property
    def ports(self):
        return {"tcp_port": self.tcp.getsockname()[1], "udp_port": self.udp.getsockname()[1]}

    # ---- requisições ao supernó (UDP) ---------------------------------------

    def request(self, kind: str, **fields) -> dict:
        """
        Envia uma requisição ao supernó e devolve a resposta.
        Se não houver resposta, reenvia (UDP_ATTEMPTS vezes no total).
        """
        payload = {"type": kind, "name": self.name, **fields}
        if self.identity:
            payload = self.identity.sign(payload)   # a retransmissão reusa a assinatura
        message = p.encode(payload)
        # Consultas e alterações vão ao dono da chave no anel: o do destinatário
        # para lookup/aviso/guardar mensagem, o do próprio usuário no resto.
        key = fields.get("target") if kind in (p.LOOKUP, p.REPORT_FAILURE, p.STORE_MESSAGE)             else self.name
        owner = self.ring.owner(str(key)) if key else self.cluster_nodes[0]
        ordered = [owner] + [node for node in self.cluster_nodes if node.node_id != owner.node_id]
        # Supernós que falharam há pouco vão para o fim da fila: assim o peer
        # não paga o timeout do nó caído em toda requisição.
        now = time.monotonic()
        ordered.sort(key=lambda node: self.suspect_until.get(node.node_id, 0) > now)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.udp_timeout)
            for node in ordered:
                for attempt in range(1, p.UDP_ATTEMPTS + 1):
                    if attempt > 1:
                        self.status(f"Supernó {node.node_id} não respondeu; tentativa {attempt}/{p.UDP_ATTEMPTS}…")
                    try:
                        sock.sendto(message, node.address)
                        reply = p.decode(sock.recvfrom(p.MAX_DATAGRAM)[0])
                    except (socket.timeout, ConnectionResetError, OSError, ValueError):
                        continue
                    self.suspect_until.pop(node.node_id, None)
                    if not reply.get("ok"):
                        raise NetworkError(reply.get("error", "requisição recusada"))
                    return reply
                self.suspect_until[node.node_id] = time.monotonic() + SUSPECT_PERIOD
        self.status("Todos os supernós estão inacessíveis.")
        raise SupernodeDown("Nenhum supernó respondeu.")

    def login(self, name: str, password: str):
        """Abre (ou cria) as chaves com a senha, entra e busca o que chegou offline."""
        try:
            self.identity = security.Identity.load_or_create(name, password, self.keys_dir)
        except security.AuthError as error:
            raise NetworkError(str(error)) from error
        self.name = name
        self.request(p.LOGIN, **self.ports, **self.identity.public_keys())
        self.session_over = threading.Event()
        threading.Thread(target=self.heartbeat_loop, args=(self.session_over,),
                         daemon=True).start()
        self.fetch_offline()

    def logout(self):
        if self.name and not self.session_over.is_set():
            self.session_over.set()
            try:
                self.request(p.LOGOUT)
            except NetworkError:
                pass                            # estamos saindo de qualquer jeito

    def list_users(self) -> dict:
        """{nome: online?} de todos os usuários."""
        return dict(self.request(p.LIST_USERS)["users"])

    def close(self):
        self.logout()
        self.running = False
        self.tcp.close()
        self.udp.close()

    # ---- mensagens (TCP, direto para o outro peer) --------------------------

    def peer_key(self, name: str, reply: dict = None) -> str:
        """
        Chave X25519 de `name`, como o supernó informou da primeira vez.
        Se ela mudar depois, recusa: pode ser alguém se passando pelo usuário.
        """
        if name not in self.peer_keys:
            reply = reply or self.request(p.LOOKUP, target=name)
            self.peer_keys[name] = reply["dh_pub"]
        elif reply and reply["dh_pub"] != self.peer_keys[name]:
            raise NetworkError(f"A chave de {name} mudou; mensagem não enviada.")
        return self.peer_keys[name]

    def send(self, target: str, text: str) -> str:
        """
        Cifra a mensagem para `target` e entrega direto a ele (TCP), se estiver
        online. Se estiver offline ou não responder, guarda a mensagem cifrada
        nos supernós para entrega posterior. Devolve "entregue" ou "guardada".
        """
        if len(text) > p.MAX_TEXT:
            raise NetworkError(f"Mensagem longa demais (máx. {p.MAX_TEXT} caracteres).")
        info = self.request(p.LOOKUP, target=target)
        msg_id = uuid.uuid4().hex
        sealed = self.identity.encrypt(self.peer_key(target, info), self.name, target, msg_id, text)
        if info["online"]:
            try:
                with socket.create_connection((info["ip"], info["tcp_port"]),
                                              timeout=p.TCP_TIMEOUT) as conn:
                    p.send_frame(conn, {"type": p.MESSAGE, "from": self.name,
                                        "msg_id": msg_id, **sealed})
                    p.recv_frame(conn)          # espera o ACK
                return "entregue"
            except (OSError, ValueError):
                self.request(p.REPORT_FAILURE, target=target)
        self.request(p.STORE_MESSAGE, target=target, msg_id=msg_id,
                     nonce_msg=sealed["nonce"], ct=sealed["ct"])
        return "guardada"

    def deliver(self, sender, msg_id, nonce, ct, stored):
        """Decifra e entrega uma mensagem à interface (uma vez por msg_id)."""
        if msg_id in self.seen:
            return
        try:
            text = self.identity.decrypt(self.peer_key(sender), sender, self.name, msg_id, nonce, ct)
        except (security.AuthError, NetworkError) as error:
            self.status(f"Mensagem de {sender} descartada: {error}")
            return
        self.seen.add(msg_id)
        self.events.put(("message", sender, text, stored))

    def fetch_offline(self):
        """Busca nos supernós as mensagens guardadas para mim e confirma o recebimento."""
        while True:
            reply = self.request(p.FETCH_MESSAGES)
            for m in reply["messages"]:
                self.deliver(m["sender"], m["msg_id"], m["nonce"], m["ct"], stored=True)
            if reply["messages"]:
                self.request(p.ACK_MESSAGES, ids=[m["msg_id"] for m in reply["messages"]])
            if not reply["more"]:
                return

    def accept_loop(self):
        """Thread: aceita conexões TCP de outros peers."""
        while self.running:
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.receive, args=(conn,), daemon=True).start()

    def receive(self, conn):
        """Thread: lê uma mensagem, entrega à interface e confirma com ACK."""
        with conn:
            try:
                conn.settimeout(p.TCP_TIMEOUT)
                message = p.recv_frame(conn)
                p.send_frame(conn, {"type": p.ACK})
                self.deliver(message["from"], message["msg_id"], message["nonce"],
                             message["ct"], stored=False)
            except (OSError, ValueError, KeyError, NetworkError):
                pass

    # ---- presença: heartbeat e sondagem (ADR 0002) --------------------------

    def heartbeat_loop(self, session_over: threading.Event):
        """Thread: manda heartbeat periodicamente até a sessão acabar."""
        while not session_over.wait(self.heartbeat_interval):
            try:
                self.request(p.HEARTBEAT)
            except SupernodeDown:
                pass                            # tenta de novo no próximo ciclo
            except NetworkError as error:       # o supernó nos deu por offline
                self.lose_session(str(error))

    def probe_loop(self):
        """Thread: escuta sondagens do supernó e responde com uma reconexão."""
        while self.running:
            try:
                message = p.decode(self.udp.recvfrom(p.MAX_DATAGRAM)[0])
            except (socket.timeout, ValueError):
                continue
            except OSError:
                break
            if message.get("type") == p.PROBE and not self.session_over.is_set():
                threading.Thread(target=self.reconnect, daemon=True).start()

    def reconnect(self):
        self.status("Supernó sondou este peer; respondendo…")
        try:
            self.request(p.RECONNECT, **self.ports)
            self.status("Presença confirmada ao supernó.")
        except SupernodeDown:
            pass
        except NetworkError as error:           # o supernó nos deu por offline
            self.lose_session(str(error))

    def lose_session(self, reason: str):
        self.session_over.set()
        self.events.put(("lost", reason))

    def status(self, text: str):
        self.events.put(("status", text))


# ===========================================================================
# Interface
# ===========================================================================

GREEN, GRAY = "#1a9c3c", "#8a8a8a"


class App(tk.Tk):

    def __init__(self, net: Network):
        super().__init__()
        self.net = net
        self.title("SDzap")
        self.geometry("720x460")
        self.results = queue.Queue()   # resultados das threads de trabalho

        self.status_text = tk.StringVar(value="Desconectado.")
        self.status_bar = ttk.Label(self, textvariable=self.status_text, relief="sunken",
                                    padding=(6, 2))
        self.status_bar.pack(side="bottom", fill="x")
        self.screen = None
        self.early_messages = []       # mensagens que chegam antes da tela de conversa
        self.refresh_job = None        # atualização periódica da lista de usuários
        self.show_login()

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.poll)

    # ---- threads -> interface -------------------------------------------------

    def in_background(self, work, on_done, on_error=None):
        """
        Roda work() fora da thread do Tk (a rede pode demorar) e depois
        chama on_done(resultado) ou on_error(erro) de volta na thread do Tk.
        """
        on_error = on_error or (lambda error: self.status_text.set(str(error)))

        def worker():
            try:
                self.results.put((on_done, work()))
            except NetworkError as error:
                self.results.put((on_error, error))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        """A cada 100 ms, na thread do Tk: trata resultados e eventos da rede."""
        while not self.results.empty():
            callback, value = self.results.get()
            try:
                callback(value)
            except tk.TclError:
                pass                    # a tela que pediu já foi fechada
        while not self.net.events.empty():
            kind, *data = self.net.events.get()
            if kind == "status":
                self.status_text.set(data[0])
            elif kind == "message" and self.screen == "chat":
                self.on_message(*data)
            elif kind == "message":         # chegou durante o login: mostra no chat
                self.early_messages.append(data)
            elif kind == "lost":
                messagebox.showwarning("SDzap", f"{data[0]}\nEntre novamente.")
                self.show_login()
        self.after(100, self.poll)

    def clear(self):
        """Apaga a tela atual (menos a barra de status)."""
        if self.refresh_job:
            self.after_cancel(self.refresh_job)
            self.refresh_job = None
        for widget in self.winfo_children():
            if widget is not self.status_bar:
                widget.destroy()

    # ---- tela de login ----------------------------------------------------------

    def show_login(self):
        self.clear()
        self.screen = "login"
        box = ttk.Frame(self)
        box.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(box, text="SDzap", font=("TkDefaultFont", 18, "bold")).pack(pady=(0, 12))
        ttk.Label(box, text="Seu nome:").pack(anchor="w")
        entry = ttk.Entry(box, width=24)
        entry.pack(pady=4)
        ttk.Label(box, text="Senha (no 1º acesso, cria a sua):").pack(anchor="w")
        password = ttk.Entry(box, width=24, show="•")
        password.pack(pady=4)
        button = ttk.Button(box, text="Entrar")
        button.pack(pady=8)
        entry.focus_set()

        def login(_event=None):
            name, secret = entry.get().strip(), password.get()
            if not name or not secret:
                return
            button.configure(state="disabled")
            self.status_text.set("Entrando…")

            def failed(error):
                button.configure(state="normal")
                self.status_text.set(str(error))
                messagebox.showerror("SDzap", str(error))

            self.in_background(lambda: self.net.login(name, secret), lambda _: self.show_chat(), failed)

        button.configure(command=login)
        entry.bind("<Return>", lambda _e: password.focus_set())
        password.bind("<Return>", login)

    # ---- tela de conversa -------------------------------------------------------

    def show_chat(self):
        self.clear()
        self.screen = "chat"
        self.title(f"SDzap: {self.net.name}")
        self.status_text.set(f"Online como {self.net.name}.")
        self.users = {}       # nome -> online? (informado pelo supernó)
        self.unread = set()   # quem mandou mensagem que ainda não li
        self.history = {}     # nome -> linhas da conversa (só em memória)
        self.current = None   # conversa aberta

        # esquerda: usuários
        # Treeview (e não Listbox) porque permite cor e negrito por linha.
        # Cada linha tem como identificador (iid) o próprio nome do usuário.
        self.user_list = ttk.Treeview(self, show="tree", selectmode="browse")
        self.user_list.column("#0", width=200)
        self.user_list.pack(side="left", fill="y", padx=6, pady=6)
        self.user_list.bind("<<TreeviewSelect>>", self.on_select)
        bold = font.nametofont("TkDefaultFont").copy()
        bold.configure(weight="bold")
        self.user_list.tag_configure("online", foreground=GREEN)
        self.user_list.tag_configure("offline", foreground=GRAY)
        self.user_list.tag_configure("unread", font=bold)

        # direita: conversa + campo de digitação
        right = ttk.Frame(self)
        right.pack(side="left", fill="both", expand=True, padx=(0, 6), pady=6)
        self.header = ttk.Label(right, text="Escolha alguém na lista",
                                font=("TkDefaultFont", 11, "bold"))
        self.header.pack(anchor="w")
        # A linha de envio é empacotada ANTES da área de texto: quando falta
        # espaço, o pack corta primeiro o que foi empacotado por último.
        compose = ttk.Frame(right)             # campo de texto + botão Enviar
        compose.pack(side="bottom", fill="x")
        self.entry = ttk.Entry(compose)
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", self.on_send)
        ttk.Button(compose, text="Enviar", command=self.on_send).pack(side="left", padx=(4, 0))
        # height=1: a área de texto só ocupa o espaço que sobrar (expand=True)
        self.text = tk.Text(right, state="disabled", wrap="word", height=1)
        self.text.pack(fill="both", expand=True, pady=4)

        self.refresh_users()
        for data in self.early_messages:
            self.on_message(*data)
        self.early_messages.clear()

    def refresh_users(self):
        """Pede a lista de usuários ao supernó e se reagenda a cada 30 s."""
        def done(users):
            users.pop(self.net.name, None)
            self.users = users
            self.draw_users()

        def work():
            self.net.fetch_offline()        # o que foi guardado enquanto eu estava fora
            return self.net.list_users()

        self.in_background(work, done)
        self.refresh_job = self.after(p.USER_LIST_REFRESH * 1000, self.refresh_users)

    def draw_users(self):
        """
        Verde = online; cinza com "(offline)" = offline.
        Negrito com ✉ = tem mensagem não lida.
        """
        self.user_list.delete(*self.user_list.get_children())
        for name, online in sorted(self.users.items()):
            label = f"●  {name}" + ("" if online else "  (offline)")
            tags = ["online" if online else "offline"]
            if name in self.unread:
                label += "  ✉"
                tags.append("unread")
            self.user_list.insert("", "end", iid=name, text=label, tags=tags)
        if self.current in self.users:
            self.user_list.selection_set(self.current)
        # O título da janela mostra quantas conversas têm mensagem não lida.
        count = f"({len(self.unread)}) " if self.unread else ""
        self.title(f"{count}SDzap: {self.net.name}")

    def on_select(self, _event=None):
        selection = self.user_list.selection()
        if not selection or selection[0] == self.current:
            return
        self.current = selection[0]
        self.header.configure(text=self.current)
        self.draw_text()
        self.entry.focus_set()
        if self.current in self.unread:     # abriu a conversa: está lida
            self.unread.discard(self.current)
            self.draw_users()

    def draw_text(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "\n".join(self.history.get(self.current, [])))
        self.text.configure(state="disabled")
        self.text.see("end")

    def add_line(self, name, line):
        self.history.setdefault(name, []).append(f"[{time.strftime('%H:%M')}] {line}")
        if name == self.current:
            self.draw_text()

    def on_send(self, _event=None):
        text, target = self.entry.get().strip(), self.current
        if not text or not target:
            return
        self.entry.delete(0, "end")
        def sent(result):
            note = "" if result == "entregue" else                 "  (guardada: será entregue quando ele(a) entrar)"
            self.add_line(target, f"você: {text}{note}")

        self.in_background(lambda: self.net.send(target, text), sent,
                           lambda error: self.add_line(target, f"⚠ não entregue: {text} ({error})"))

    def on_message(self, sender, text, stored=False):
        self.add_line(sender, f"{sender}: {text}" + ("  (recebida offline)" if stored else ""))
        if not stored:
            self.users[sender] = True       # acabou de falar comigo: está online
        if sender != self.current:          # conversa fechada: marca como não lida
            self.unread.add(sender)
        self.draw_users()

    def on_close(self):
        self.net.close()                    # faz logout
        self.destroy()


# ===========================================================================

def main():
    parser = argparse.ArgumentParser(description="Peer do SDzap")
    parser.add_argument("--supernode", default="127.0.0.1:5000", help="supernó único (modo legado)")
    parser.add_argument("--supernodes", default="", help="cluster: id=host:porta,id=host:porta")
    parser.add_argument("--demo", action="store_true", help="heartbeat a cada 10 s")
    args = parser.parse_args()

    if args.supernodes:
        nodes = parse_node_list(args.supernodes)
        if not nodes:
            parser.error("--supernodes precisa informar ao menos um nó")
        net = Network(nodes, heartbeat_interval=10 if args.demo else p.HEARTBEAT_INTERVAL)
    else:
        host, port = args.supernode.rsplit(":", 1)
        net = Network((host, int(port)), heartbeat_interval=10 if args.demo else p.HEARTBEAT_INTERVAL)
    App(net).mainloop()


if __name__ == "__main__":
    main()
