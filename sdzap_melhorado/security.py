"""
security.py: autenticação e criptografia de ponta a ponta do SDzap.

Cada usuário tem duas chaves, criadas no primeiro login e guardadas num
arquivo local cifrado com a senha (a senha nunca vai para a rede):

  - Ed25519 (assinatura): o peer assina toda requisição ao supernó. O
    supernó guarda a chave pública no cadastro do nome (o primeiro login
    registra o nome; os seguintes precisam da mesma chave) e confere a
    assinatura. Ninguém mais consegue entrar, sair ou se passar pelo nome.
  - X25519 (troca de chaves): dois peers combinam um segredo
    Diffie-Hellman; dele sai (HKDF-SHA256) a chave AES-256-GCM que cifra
    as mensagens. O supernó repassa só as chaves públicas e, quando guarda
    mensagens para quem está offline, guarda só o texto cifrado.

Formato de uma requisição assinada (UDP, JSON):

    {"type": "lookup", "name": "alice", "target": "bob",
     "ts": 1764000000.5, "nonce": "9f1c...", "sig": "<base64>"}

A assinatura cobre o JSON canônico (chaves ordenadas) de todos os campos
menos "sig". "ts" limita a validade a AUTH_WINDOW segundos e "nonce"
deixa o supernó reconhecer uma retransmissão da mesma requisição.
"""

import base64
import json
import os
import secrets
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

AUTH_WINDOW = 120.0          # s: idade máxima de uma requisição assinada
HKDF_INFO = b"sdzap-e2e-v1"


class AuthError(Exception):
    """Senha errada, assinatura inválida ou mensagem adulterada."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical(message: dict) -> bytes:
    """Bytes assinados: o JSON ordenado de todos os campos, menos "sig"."""
    body = {k: v for k, v in message.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ===========================================================================
# Identidade do usuário (lado do peer)
# ===========================================================================

class Identity:

    def __init__(self, name: str, sign_key: Ed25519PrivateKey, dh_key: X25519PrivateKey):
        self.name = name
        self.sign_key = sign_key
        self.dh_key = dh_key
        self._shared = {}            # dh_pub do outro -> chave AES (cache)

    @classmethod
    def generate(cls, name: str) -> "Identity":
        return cls(name, Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @classmethod
    def load_or_create(cls, name: str, password: str, folder: str) -> "Identity":
        """
        Abre as chaves de `name` com a senha; no primeiro uso, cria e salva.
        Levanta AuthError se a senha estiver errada.
        """
        if not password:
            raise AuthError("Digite uma senha.")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"{name}.key.json")
        secret = password.encode("utf-8")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                stored = json.load(f)
            try:
                sign_key = serialization.load_pem_private_key(stored["sign"].encode(), secret)
                dh_key = serialization.load_pem_private_key(stored["dh"].encode(), secret)
            except (ValueError, TypeError) as error:
                raise AuthError("Senha incorreta para este usuário.") from error
            return cls(name, sign_key, dh_key)
        identity = cls.generate(name)
        crypt = serialization.BestAvailableEncryption(secret)
        pem = lambda key: key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8, crypt).decode()
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"name": name, "sign": pem(identity.sign_key), "dh": pem(identity.dh_key)}, f)
        return identity

    def public_keys(self) -> dict:
        raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
        return {"sign_pub": b64(self.sign_key.public_key().public_bytes(*raw)),
                "dh_pub": b64(self.dh_key.public_key().public_bytes(*raw))}

    def sign(self, message: dict) -> dict:
        """Devolve uma cópia de `message` com ts, nonce e sig."""
        signed = {**message, "ts": time.time(), "nonce": secrets.token_hex(8)}
        signed["sig"] = b64(self.sign_key.sign(canonical(signed)))
        return signed

    # ---- ponta a ponta --------------------------------------------------------

    def _key_for(self, peer_dh_pub: str) -> AESGCM:
        if peer_dh_pub not in self._shared:
            shared = self.dh_key.exchange(X25519PublicKey.from_public_bytes(unb64(peer_dh_pub)))
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(shared)
            self._shared[peer_dh_pub] = AESGCM(key)
        return self._shared[peer_dh_pub]

    def encrypt(self, peer_dh_pub: str, sender: str, target: str, msg_id: str, text: str) -> dict:
        """{"nonce", "ct"} da mensagem; remetente, destino e id entram como dado autenticado."""
        nonce = secrets.token_bytes(12)
        aad = f"{sender}>{target}|{msg_id}".encode("utf-8")
        ct = self._key_for(peer_dh_pub).encrypt(nonce, text.encode("utf-8"), aad)
        return {"nonce": b64(nonce), "ct": b64(ct)}

    def decrypt(self, peer_dh_pub: str, sender: str, target: str, msg_id: str,
                nonce: str, ct: str) -> str:
        aad = f"{sender}>{target}|{msg_id}".encode("utf-8")
        try:
            return self._key_for(peer_dh_pub).decrypt(unb64(nonce), unb64(ct), aad).decode("utf-8")
        except (InvalidTag, ValueError) as error:
            raise AuthError("mensagem adulterada ou de remetente falso") from error


# ===========================================================================
# Verificação (lado do supernó)
# ===========================================================================

def verify(message: dict, sign_pub: str, now: float = None) -> None:
    """Confere assinatura e validade de uma requisição. Levanta AuthError."""
    now = time.time() if now is None else now
    try:
        ts = float(message["ts"])
        signature = unb64(message["sig"])
        str(message["nonce"])
    except (KeyError, TypeError, ValueError) as error:
        raise AuthError("requisição sem assinatura") from error
    if abs(now - ts) > AUTH_WINDOW:
        raise AuthError("requisição expirada (confira o relógio)")
    try:
        Ed25519PublicKey.from_public_bytes(unb64(sign_pub)).verify(signature, canonical(message))
    except (InvalidSignature, ValueError) as error:
        raise AuthError("assinatura inválida") from error
