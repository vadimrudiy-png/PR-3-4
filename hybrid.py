import json, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from asym import rsa_encrypt, rsa_decrypt, load_priv, load_pub

def encrypt_hybrid(pub_pem_path: str, in_path: str, out_path: str) -> int:
    pub = load_pub(pub_pem_path)
    aes_key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    kct = rsa_encrypt(pub, aes_key)
    aad = json.dumps({'v': 1, 'mode': 'HYBRID-GCM', 'alg': 'AES-256-GCM+RSA-OAEP', 'nonce': nonce.hex()}, separators=(',', ':')).encode()
    ct = AESGCM(aes_key).encrypt(nonce, open(in_path, 'rb').read(), aad)
    open(out_path, 'wb').write(b'CHYB' + len(aad).to_bytes(2, 'big') + aad + len(kct).to_bytes(2, 'big') + kct + ct)
    return pub.key_size

def decrypt_hybrid(priv_pem_path: str, password: str, in_path: str, out_path: str) -> int:
    with open(in_path, 'rb') as f:
        if f.read(4) != b'CHYB': raise ValueError('Bad magic header')
        aad = f.read(int.from_bytes(f.read(2), 'big'))
        kct = f.read(int.from_bytes(f.read(2), 'big'))
        body = f.read()
    priv = load_priv(priv_pem_path, password)
    aes_key = rsa_decrypt(priv, kct)
    pt = AESGCM(aes_key).decrypt(bytes.fromhex(json.loads(aad.decode())['nonce']), body, aad)
    open(out_path, 'wb').write(pt)
    return priv.key_size
