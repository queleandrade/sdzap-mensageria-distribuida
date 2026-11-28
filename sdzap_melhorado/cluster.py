"""Utilitários de cluster: hash consistente e configuração estática dos supernós.

Formato de --cluster: id=host:porta,id=host:porta
"""
from __future__ import annotations
import hashlib
from dataclasses import dataclass

@dataclass(frozen=True)
class Node:
    node_id: str
    host: str
    port: int

    @property
    def address(self):
        return (self.host, self.port)


def parse_node_list(value: str | None) -> list[Node]:
    """'id=host:porta,id=host:porta' -> [Node, ...]"""
    nodes = []
    for item in (value or '').split(','):
        item = item.strip()
        if not item:
            continue
        try:
            node_id, endpoint = item.split('=', 1)
            host, port = endpoint.rsplit(':', 1)
            nodes.append(Node(node_id.strip(), host.strip(), int(port)))
        except ValueError as exc:
            raise ValueError(f"nó inválido '{item}'. Use id=host:porta") from exc
    return nodes


def parse_nodes(value: str | None, self_id: str, self_host: str, self_port: int) -> list[Node]:
    nodes = [Node(self_id, self_host, int(self_port))]
    nodes += [node for node in parse_node_list(value) if node.node_id != self_id]
    unique = {n.node_id: n for n in nodes}
    if len(unique) != len(nodes):
        raise ValueError('IDs de supernó duplicados na configuração')
    return sorted(unique.values(), key=lambda n: n.node_id)


class ConsistentHashRing:
    """Anel SHA-256 com réplicas virtuais para distribuir chaves entre nós."""
    def __init__(self, nodes: list[Node], replicas: int = 128):
        if not nodes:
            raise ValueError('o cluster precisa ter ao menos um supernó')
        self._ring = []
        for node in nodes:
            for replica in range(replicas):
                key = f'{node.node_id}:{replica}'.encode()
                self._ring.append((hashlib.sha256(key).digest(), node))
        self._ring.sort(key=lambda item: item[0])

    def owner(self, key: str) -> Node:
        point = hashlib.sha256(key.encode('utf-8')).digest()
        lo, hi = 0, len(self._ring)
        while lo < hi:
            mid = (lo + hi) // 2
            if self._ring[mid][0] < point:
                lo = mid + 1
            else:
                hi = mid
        return self._ring[lo % len(self._ring)][1]
