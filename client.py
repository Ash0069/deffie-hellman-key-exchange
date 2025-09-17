# client.py
import asyncio, base64
import websockets
import sys
import json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization
import os

# Generate ECDH keypair
private_key = ec.generate_private_key(ec.SECP256R1())
public_key = private_key.public_key()

def serialize_pubkey(pub):
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

def deserialize_pubkey(pub_bytes: str):
    print(f"[Bob DEBUG] Received raw key:\n{pub_bytes}")
    return serialization.load_pem_public_key(pub_bytes.encode())

def encrypt_message(key, plaintext: str):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return json.dumps({
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    })

def decrypt_message(key, msg: str):
    try:
        data = json.loads(msg)
        iv = base64.b64decode(data["iv"])
        ciphertext = base64.b64decode(data["ciphertext"])
        cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
        decryptor = cipher.decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()
    except Exception:
        # Not a chat message (probably PEM key)
        return None

async def chat(name):
    uri = "ws://localhost:8080"
    async with websockets.connect(uri) as ws:
        # send own public key
        await ws.send(serialize_pubkey(public_key))

        # receive peer public key
        peer_key = await ws.recv()
        peer_public = deserialize_pubkey(peer_key)

        # derive shared key
        shared_secret = private_key.exchange(ec.ECDH(), peer_public)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"dh-demo"
        ).derive(shared_secret)

        aesgcm = AESGCM(derived_key)
        print(f"[{name}] Secure channel established ✅")

        async def receiver():
            nonlocal derived_key
            async for message in ws:
                if message.startswith("-----BEGIN PUBLIC KEY-----"):
                    # Received peer's public key
                    peer_public = deserialize_pubkey(message)
                    shared_secret = private_key.exchange(ec.ECDH(), peer_public)
                    derived_key = HKDF(
                        algorithm=hashes.SHA256(),
                        length=32,
                        salt=None,
                        info=b"handshake"
                    ).derive(shared_secret)
                    print(f"[{name}] Secure channel established ✅")
                else:
                    if derived_key:
                        plaintext = decrypt_message(derived_key, message)
                        if plaintext:
                            print(f"\n[Peer] {plaintext}\n[{name}] > ", end="")

        async def sender():
            nonlocal derived_key
            while True:
                msg = await asyncio.get_event_loop().run_in_executor(None, input, f"[{name}] > ")
                if derived_key and msg.strip():
                    await ws.send(encrypt_message(derived_key, msg))

        await asyncio.gather(receiver(), sender())

asyncio.run(chat(sys.argv[1]))