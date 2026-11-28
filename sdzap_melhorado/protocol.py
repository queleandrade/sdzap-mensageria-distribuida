"""
protocol.py: o que supernó e peers precisam combinar entre si.

Há dois canais, com formatos diferentes (ADR 0001):

1. GERÊNCIA, peer <-> supernó, por UDP
   Um datagrama = um objeto JSON. Toda mensagem tem o campo "type".
   O supernó sempre responde com {"ok": true, ...} ou {"ok": false, "error": "..."}.

       peer  -> supernó:  {"type": "lookup", "name": "alice", "target": "bob"}
       supernó -> peer:   {"ok": true, "ip": "10.0.0.7", "tcp_port": 40211}

2. MENSAGENS, peer <-> peer, por TCP
   O TCP entrega um fluxo contínuo de bytes e não preserva os limites
   entre mensagens. Por isso cada mensagem vai "enquadrada": 4 bytes com
   o tamanho do corpo, seguidos do corpo (JSON).

       [ tamanho: 4 bytes ][ {"type": "message", "from": "alice", "text": "oi"} ]
"""

import json
import struct

# ---------------------------------------------------------------------------
# Tempos (em segundos). Para demonstrar em sala, diminua pela linha de comando.
# ---------------------------------------------------------------------------

UDP_TIMEOUT = 1.0            # espera pela resposta do supernó
UDP_ATTEMPTS = 2             # tentativas antes de dar o supernó por inacessível
TCP_TIMEOUT = 5.0            # para entregar uma mensagem a outro peer

HEARTBEAT_INTERVAL = 5 * 60  # peer -> supernó: "continuo vivo"
HEARTBEAT_DEADLINE = 10 * 60 # sem heartbeat por esse tempo -> sondagem
WATCH_INTERVAL = 30          # a cada quanto a vigia do supernó procura atrasados
PROBE_TIMEOUT = 5.0          # espera pela reconexão a cada sondagem
PROBE_ATTEMPTS = 3           # sondagens sem resposta -> logout forçado

USER_LIST_REFRESH = 30       # a interface atualiza a lista de usuários

MAX_DATAGRAM = 8192          # cabe a lista de ~200 usuários
MAX_TEXT = 1000              # caracteres por mensagem (o cifrado cabe num datagrama)
FETCH_BUDGET = 6000          # bytes de mensagens guardadas por resposta de fetch

# ---------------------------------------------------------------------------
# Tipos de mensagem
# ---------------------------------------------------------------------------

# peer -> supernó (UDP). Toda requisição leva "name": quem está pedindo,
# e é assinada pelo peer (ts, nonce, sig; ver security.py).
LOGIN = "login"                    # + tcp_port, udp_port, sign_pub, dh_pub
LOGOUT = "logout"
HEARTBEAT = "heartbeat"
LOOKUP = "lookup"                  # + target -> online?, ip, tcp_port, dh_pub
LIST_USERS = "list_users"
REPORT_FAILURE = "report_failure"  # + target: "não consegui falar com ele"
RECONNECT = "reconnect"            # + tcp_port, udp_port: resposta a uma sondagem
STORE_MESSAGE = "store_message"    # + target, msg_id, nonce, ct: guarda para entrega posterior
FETCH_MESSAGES = "fetch_messages"  # -> messages: as guardadas para mim, ainda não entregues
ACK_MESSAGES = "ack_messages"      # + ids: recebi, podem marcar como entregues

# supernó -> peer (UDP, na porta UDP do peer)
PROBE = "probe"

# peer -> peer (TCP)
MESSAGE = "message"                # + from, msg_id, nonce, ct (cifrado de ponta a ponta)
ACK = "ack"


# ---------------------------------------------------------------------------
# UDP: um datagrama = um JSON
# ---------------------------------------------------------------------------

def encode(message: dict) -> bytes:
    """dict -> bytes, para enviar por UDP."""
    return json.dumps(message).encode("utf-8")


def decode(data: bytes) -> dict:
    """bytes -> dict. Levanta ValueError se não for um JSON válido do protocolo."""
    message = json.loads(data.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("a mensagem deveria ser um objeto JSON")
    return message


# ---------------------------------------------------------------------------
# TCP: mensagens enquadradas com o tamanho na frente
# ---------------------------------------------------------------------------

_HEADER = struct.Struct("!I")  # inteiro sem sinal de 4 bytes, ordem de rede


def send_frame(sock, message: dict) -> None:
    """Envia uma mensagem: 4 bytes de tamanho + JSON."""
    body = encode(message)
    sock.sendall(_HEADER.pack(len(body)) + body)


def recv_frame(sock) -> dict:
    """Recebe exatamente uma mensagem enviada por send_frame."""
    (size,) = _HEADER.unpack(_recv_exactly(sock, _HEADER.size))
    return decode(_recv_exactly(sock, size))


def _recv_exactly(sock, size: int) -> bytes:
    """
    recv(n) devolve ATÉ n bytes, às vezes menos. Então é preciso repetir
    até juntar os `size` bytes. Se recv devolver b"", o outro lado fechou.
    """
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("conexão fechada no meio de uma mensagem")
        data += chunk
    return data
