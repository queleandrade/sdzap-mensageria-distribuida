"""
peer.py: o programa do usuário (rede + interface Tkinter).

    python peer.py                              # supernó em 127.0.0.1:5000
    python peer.py --supernode 192.168.0.10:5000
    python peer.py --demo                       # heartbeat a cada 10 s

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
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import font, messagebox, ttk

import protocol as p


class NetworkError(Exception):
    """Algo deu errado na rede; a mensagem já está pronta para o usuário."""


class SupernodeDown(NetworkError):
    """O supernó não respondeu a nenhuma tentativa."""


# ===========================================================================
# Rede
# ===========================================================================

class Network:

    def __init__(self, supernode, heartbeat_interval=p.HEARTBEAT_INTERVAL,
                 udp_timeout=p.UDP_TIMEOUT):
        self.supernode = supernode              # (ip, porta) do supernó
        self.heartbeat_interval = heartbeat_interval
        self.udp_timeout = udp_timeout
        self.name = None                        # preenchido no login

        # Eventos para a interface:
        #   ("message", remetente, texto) | ("status", texto) | ("lost", motivo)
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
        message = p.encode({"type": kind, "name": self.name, **fields})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.udp_timeout)
            for attempt in range(1, p.UDP_ATTEMPTS + 1):
                if attempt > 1:
                    self.status(f"Supernó não respondeu; tentativa {attempt}/{p.UDP_ATTEMPTS}…")
                sock.sendto(message, self.supernode)
                try:
                    reply = p.decode(sock.recvfrom(p.MAX_DATAGRAM)[0])
                except (socket.timeout, ConnectionResetError):
                    continue
                if not reply["ok"]:
                    raise NetworkError(reply["error"])
                return reply
        self.status("Supernó inacessível.")
        raise SupernodeDown("O supernó não respondeu.")

    def login(self, name: str):
        self.name = name
        self.request(p.LOGIN, **self.ports)
        self.session_over = threading.Event()
        threading.Thread(target=self.heartbeat_loop, args=(self.session_over,),
                         daemon=True).start()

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

    def send(self, target: str, text: str):
        """
        Pergunta ao supernó onde `target` está e entrega a mensagem direto
        a ele. Se o peer não responder, manda um aviso de falha ao supernó.
        """
        address = self.request(p.LOOKUP, target=target)
        try:
            with socket.create_connection((address["ip"], address["tcp_port"]),
                                          timeout=p.TCP_TIMEOUT) as conn:
                p.send_frame(conn, {"type": p.MESSAGE, "from": self.name, "text": text})
                p.recv_frame(conn)              # espera o ACK
        except (OSError, ValueError):
            self.request(p.REPORT_FAILURE, target=target)
            raise NetworkError(f"{target} não respondeu (o supernó foi avisado).")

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
                self.events.put(("message", message["from"], message["text"]))
                p.send_frame(conn, {"type": p.ACK})
            except (OSError, ValueError, KeyError):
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
        button = ttk.Button(box, text="Entrar")
        button.pack(pady=8)
        entry.focus_set()

        def login(_event=None):
            name = entry.get().strip()
            if not name:
                return
            button.configure(state="disabled")
            self.status_text.set("Entrando…")

            def failed(error):
                button.configure(state="normal")
                self.status_text.set(str(error))
                messagebox.showerror("SDzap", str(error))

            self.in_background(lambda: self.net.login(name), lambda _: self.show_chat(), failed)

        button.configure(command=login)
        entry.bind("<Return>", login)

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

    def refresh_users(self):
        """Pede a lista de usuários ao supernó e se reagenda a cada 30 s."""
        def done(users):
            users.pop(self.net.name, None)
            self.users = users
            self.draw_users()

        self.in_background(self.net.list_users, done)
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
        self.in_background(lambda: self.net.send(target, text),
                           lambda _: self.add_line(target, f"você: {text}"),
                           lambda error: self.add_line(target, f"⚠ não entregue: {text} ({error})"))

    def on_message(self, sender, text):
        self.add_line(sender, f"{sender}: {text}")
        self.users[sender] = True           # acabou de falar comigo: está online
        if sender != self.current:          # conversa fechada: marca como não lida
            self.unread.add(sender)
        self.draw_users()

    def on_close(self):
        self.net.close()                    # faz logout
        self.destroy()


# ===========================================================================

def main():
    parser = argparse.ArgumentParser(description="Peer do SDzap")
    parser.add_argument("--supernode", default="127.0.0.1:5000", help="host:porta")
    parser.add_argument("--demo", action="store_true", help="heartbeat a cada 10 s")
    args = parser.parse_args()

    host, port = args.supernode.rsplit(":", 1)
    net = Network((host, int(port)), heartbeat_interval=10 if args.demo else p.HEARTBEAT_INTERVAL)
    App(net).mainloop()


if __name__ == "__main__":
    main()
