import os, json, time, base64, struct, secrets
from typing import Optional
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import padding, hashes, hmac as hmac_lib

MAGIC, VERSION, CHUNK = b'CSYM', 1, 1024 * 1024

def _derive_keys(master_key: bytes, salt: bytes, enc_len: int):
    if len(master_key) not in (16, 24, 32): raise ValueError(f"Invalid AES key length: {len(master_key)*8} bits")
    okm = HKDF(algorithm=hashes.SHA256(), length=enc_len + 32, salt=salt, info=b'pr3-4-aes').derive(master_key)
    return okm[:enc_len], okm[enc_len:]

class SymKeyStore:
    def __init__(self, path='keystore.json'):
        self.path, self.db = path, {'keys': []}
        if os.path.exists(path): self.db = json.load(open(path, 'r', encoding='utf-8'))

    def new(self, label: str, bits: int = 256, max_uses: int = 100):
        if bits not in (128, 192, 256): raise ValueError("Bits must be 128/192/256")
        key, salt, now = secrets.token_bytes(bits // 8), secrets.token_bytes(16), int(time.time())
        meta = {'label': label, 'key_id': secrets.token_hex(8), 'bits': bits, 'salt': salt.hex(),
                'key_b64': base64.b64encode(key).decode(), 'created_at': now,
                'expires_at': now + 30*86400, 'uses': 0, 'max_uses': max_uses, 'status': 'active'}
        for k in self.db['keys']:
            if k['label'] == label and k['status'] == 'active': k['status'] = 'rotated'
        self.db['keys'].append(meta); self.save()
        return meta, key

    def get_active(self, label: str) -> bytes:
        for k in reversed(self.db['keys']):
            if k['label'] == label and k['status'] == 'active':
                if k['uses'] >= k.get('max_uses', 100) or int(time.time()) > k.get('expires_at', 2**32):
                    raise ValueError(f"Key '{label}' expired; run 'sym rotate'")
                k['uses'] += 1; self.save()
                return base64.b64decode(k['key_b64'])
        raise ValueError(f"Active key '{label}' not found")

    def save(self):
        json.dump(self.db, open(self.path, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)

def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(',', ':')).encode('utf-8')
    return MAGIC + struct.pack('>H', len(blob)) + blob

def _unpack_header(fp) -> dict:
    if fp.read(4) != MAGIC: raise ValueError('Bad magic header')
    (hl,) = struct.unpack('>H', fp.read(2))
    return json.loads(fp.read(hl).decode('utf-8'))

def encrypt_gcm(in_path: str, out_path: str, key: bytes, aad: Optional[bytes] = None):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    enc_key, _ = _derive_keys(key, salt, len(key))
    h = {'v': VERSION, 'mode': 'GCM', 'salt': salt.hex(), 'nonce': nonce.hex(), 'alg': f'AES-{len(key)*8}-GCM'}
    header = _pack_header(h)
    ct = AESGCM(enc_key).encrypt(nonce, open(in_path, 'rb').read(), header if aad is None else aad)
    with open(out_path, 'wb') as fo: fo.write(header); fo.write(ct)

def decrypt_gcm(in_path: str, out_path: str, key: bytes, aad: Optional[bytes] = None):
    with open(in_path, 'rb') as f:
        hdr = _unpack_header(f); data = f.read()
    if hdr.get('mode') != 'GCM': raise ValueError('Expected GCM mode')
    enc_key, _ = _derive_keys(key, bytes.fromhex(hdr['salt']), len(key))
    pt = AESGCM(enc_key).decrypt(bytes.fromhex(hdr['nonce']), data, _pack_header(hdr) if aad is None else aad)
    open(out_path, 'wb').write(pt)

def encrypt_cbc_hmac(in_path: str, out_path: str, key: bytes):
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(key, salt, len(key))
    enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor(); padder = padding.PKCS7(128).padder()
    h = {'v': VERSION, 'mode': 'CBC-HMAC', 'salt': salt.hex(), 'iv': iv.hex(), 'alg': f'AES-{len(key)*8}-CBC'}
    header = _pack_header(h)
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256()); mac.update(header); mac.update(iv)
    with open(in_path, 'rb') as fi, open(out_path, 'wb') as fo:
        fo.write(header)
        while chunk := fi.read(CHUNK):
            c = enc.update(padder.update(chunk))
            if c: fo.write(c); mac.update(c)
        c = enc.update(padder.finalize()) + enc.finalize()
        if c: fo.write(c); mac.update(c)
        fo.write(mac.finalize())

def decrypt_cbc_hmac(in_path: str, out_path: str, key: bytes):
    with open(in_path, 'rb') as f:
        hdr = _unpack_header(f)
        if hdr.get('mode') != 'CBC-HMAC': raise ValueError('Expected CBC-HMAC mode')
        iv, body = bytes.fromhex(hdr['iv']), f.read()
    if len(body) < 32: raise ValueError('Truncated HMAC tag')
    enc_key, mac_key = _derive_keys(key, bytes.fromhex(hdr['salt']), len(key))
    tag, data = body[-32:], body[:-32]
    mac = hmac_lib.HMAC(mac_key, hashes.SHA256()); mac.update(_pack_header(hdr)); mac.update(iv); mac.update(data)
    mac.verify(tag)
    dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor(); unpad = padding.PKCS7(128).unpadder()
    open(out_path, 'wb').write(unpad.update(dec.update(data) + dec.finalize()) + unpad.finalize())
