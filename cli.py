import argparse, os, sys, time, base64, secrets
from cryptography.exceptions import InvalidTag, InvalidSignature
from logger import get_logger
from sym import SymKeyStore, encrypt_gcm, decrypt_gcm, encrypt_cbc_hmac, decrypt_cbc_hmac
from asym import gen_rsa, save_priv_pem, save_pub_pem, load_priv, load_pub, rsa_encrypt, rsa_decrypt, sign, verify
from hybrid import encrypt_hybrid, decrypt_hybrid

logger = get_logger()

def _resolve_sym_key(ks: SymKeyStore, args) -> bytes:
    if getattr(args, 'key', None):
        raw = base64.b64decode(args.key)
        if len(raw) not in (16, 24, 32): raise ValueError('AES key must be 128/192/256 bits')
        return raw
    if getattr(args, 'label', None): return ks.get_active(args.label)
    raise ValueError('Specify --label or --key (base64)')

def sym_cmd(args):
    ks = SymKeyStore()
    if args.action in ('new', 'rotate'):
        meta, key = ks.new(args.label, bits=args.bits)
        logger.info(f'sym.{args.action}', extra={'extra': {k: v for k, v in meta.items() if k != 'key_b64'}})
        print(f"[{args.action.upper()}] label={meta['label']} id={meta['key_id']} bits={meta['bits']} status={meta['status']}")
        print(f"KEY (base64): {base64.b64encode(key).decode()}")
    elif args.action == 'enc':
        key = _resolve_sym_key(ks, args); t0 = time.perf_counter()
        encrypt_gcm(args.infile, args.outfile, key) if args.mode == 'gcm' else encrypt_cbc_hmac(args.infile, args.outfile, key)
        dt = time.perf_counter() - t0; alg = f"AES-{len(key)*8}-{'GCM' if args.mode=='gcm' else 'CBC+HMAC'}"
        logger.info('sym.enc', extra={'extra': {'alg': alg, 'bits': len(key)*8, 'sec': round(dt, 6)}})
        print(f"[OK] Alg={alg} | Key={len(key)*8}b | Size={os.path.getsize(args.infile)}B | Time={dt*1000:.2f}ms")

    elif args.action == 'dec':
        key = _resolve_sym_key(ks, args); t0 = time.perf_counter()
        decrypt_gcm(args.infile, args.outfile, key) if args.mode == 'gcm' else decrypt_cbc_hmac(args.infile, args.outfile, key)
        dt = time.perf_counter() - t0; alg = f"AES-{len(key)*8}-{'GCM' if args.mode=='gcm' else 'CBC+HMAC'}"
        logger.info('sym.dec', extra={'extra': {'alg': alg, 'bits': len(key)*8, 'sec': round(dt, 6)}})
        print(f"[OK] Decrypted | Alg={alg} | Key={len(key)*8}b | Integrity=VERIFIED | Time={dt*1000:.2f}ms")

def rsa_cmd(args):
    t0 = time.perf_counter()
    if args.action == 'gen':
        priv, pub = gen_rsa(args.bits)
        os.makedirs(os.path.dirname(args.priv) or '.', exist_ok=True)
        save_priv_pem(priv, args.priv, args.password); save_pub_pem(pub, args.pub)
        dt = time.perf_counter() - t0
        logger.info('rsa.gen', extra={'extra': {'bits': args.bits, 'sec': round(dt, 4)}})
        print(f"[OK] RSA-{args.bits} PEM saved (PKCS#8 encrypted) in {dt*1000:.2f}ms")

    elif args.action == 'enc':
        pub = load_pub(args.pub); open(args.outfile, 'wb').write(rsa_encrypt(pub, open(args.infile, 'rb').read()))
        dt = time.perf_counter() - t0; logger.info('rsa.enc', extra={'extra': {'bits': pub.key_size, 'sec': round(dt, 6)}})
        print(f"[OK] Alg=RSA-OAEP-SHA256 | Key={pub.key_size}b | Time={dt*1000:.2f}ms")
    elif args.action == 'dec':
        priv = load_priv(args.priv, args.password); open(args.outfile, 'wb').write(rsa_decrypt(priv, open(args.infile, 'rb').read()))
        dt = time.perf_counter() - t0; logger.info('rsa.dec', extra={'extra': {'bits': priv.key_size, 'sec': round(dt, 6)}})
        print(f"[OK] Decrypted | Alg=RSA-OAEP-SHA256 | Key={priv.key_size}b | Time={dt*1000:.2f}ms")
    elif args.action == 'sign':
        priv = load_priv(args.priv, args.password); open(args.sig, 'wb').write(sign(priv, open(args.infile, 'rb').read()))
        dt = time.perf_counter() - t0; logger.info('rsa.sign', extra={'extra': {'bits': priv.key_size, 'sec': round(dt, 6)}})
        print(f"[OK] Signed | Alg=RSA-PSS-SHA256 | Key={priv.key_size}b | Time={dt*1000:.2f}ms")

    elif args.action == 'verify':
        pub = load_pub(args.pub); ok = verify(pub, open(args.sig, 'rb').read(), open(args.infile, 'rb').read())
        dt = time.perf_counter() - t0; logger.info('rsa.verify', extra={'extra': {'bits': pub.key_size, 'valid': ok}})
        print(f"[{'OK' if ok else 'FAIL'}] Verify={'VALID' if ok else 'INVALID_SIGNATURE'} | RSA-{pub.key_size} | Time={dt*1000:.2f}ms")
        if not ok: sys.exit(2)

def hybrid_cmd(args):
    t0 = time.perf_counter()
    if args.action == 'enc':
        b = encrypt_hybrid(args.pub, args.infile, args.outfile); dt = time.perf_counter() - t0
        logger.info('hybrid.enc', extra={'extra': {'rsa_bits': b, 'aes_bits': 256, 'sec': round(dt, 6)}})
        print(f"[OK] Hybrid=RSA-{b}-OAEP + AES-256-GCM | Size={os.path.getsize(args.infile)}B | Time={dt*1000:.2f}ms")
    else:
        b = decrypt_hybrid(args.priv, args.password, args.infile, args.outfile); dt = time.perf_counter() - t0
        logger.info('hybrid.dec', extra={'extra': {'rsa_bits': b, 'aes_bits': 256, 'sec': round(dt, 6)}})
        print(f"[OK] Hybrid Decrypted | RSA-{b}-OAEP + AES-256-GCM | Integrity=VERIFIED | Time={dt*1000:.2f}ms")

def bench_cmd(args):
    sizes = [int(float(s[:-2])*1048576) if s.lower().endswith('mb') else int(float(s[:-2])*1024) for s in args.sizes]
    os.makedirs('outputs', exist_ok=True); key = secrets.token_bytes(32)
    lines = ["| Size / Object | Algorithm / Mode | Enc / Gen (ms) | Dec / Verify (ms) | Throughput (MB/s) |", "|---|---|---:|---:|---:|"]
    for sz in sizes:
        p = f'outputs/bench_{sz}.bin'; open(p, 'wb').write(secrets.token_bytes(sz))
        for m in args.modes:
            t0 = time.perf_counter(); encrypt_gcm(p, p+'.enc', key) if m == 'gcm' else encrypt_cbc_hmac(p, p+'.enc', key); te = time.perf_counter() - t0
            t1 = time.perf_counter(); decrypt_gcm(p+'.enc', p+'.dec', key) if m == 'gcm' else decrypt_cbc_hmac(p+'.enc', p+'.dec', key); td = time.perf_counter() - t1
            mb = sz / 1048576; lines.append(f"| {mb:.1f} MB | AES-256-{m.upper()} | {te*1000:.2f} | {td*1000:.2f} | {mb/te:.1f} / {mb/td:.1f} |")
    sample = b'benchmark-session-key-32-bytes!!'
    for bits in args.rsa_bits:
        t0 = time.perf_counter(); priv, pub = gen_rsa(bits); tg = time.perf_counter() - t0
        t1 = time.perf_counter(); ct = rsa_encrypt(pub, sample); rsa_decrypt(priv, ct); to = time.perf_counter() - t1
        t2 = time.perf_counter(); sg = sign(priv, sample); verify(pub, sg, sample); ts = time.perf_counter() - t2
        lines.append(f"| Keygen ({bits}b) | RSA-{bits} | {tg*1000:.2f} | — | — |")
        lines.append(f"| 32 B payload | RSA-{bits} OAEP / PSS | {to*1000:.2f} (OAEP) | {ts*1000:.2f} (PSS) | — |")
    report = "\n".join(lines); open('outputs/bench.md', 'w', encoding='utf-8').write(report + "\n")
    logger.info('bench.run', extra={'extra': {'sizes': args.sizes, 'rsa_bits': args.rsa_bits}}); print(report)

def main():
    p = argparse.ArgumentParser(description='PR 3-4 Cryptographic Suite')
    sp = p.add_subparsers(dest='cmd', required=True)
    ps = sp.add_parser('sym'); ssp = ps.add_subparsers(dest='action', required=True)
    for act in ('new', 'rotate'):
        a = ssp.add_parser(act); a.add_argument('--label', required=True); a.add_argument('--bits', type=int, default=256)
    for act in ('enc', 'dec'):
        a = ssp.add_parser(act); a.add_argument('--label'); a.add_argument('--key')
        a.add_argument('--in', dest='infile', required=True); a.add_argument('--out', dest='outfile', required=True); a.add_argument('--mode', choices=['gcm', 'cbc'], required=True)
    pr = sp.add_parser('rsa'); rsp = pr.add_subparsers(dest='action', required=True)
    g = rsp.add_parser('gen'); g.add_argument('--bits', type=int, default=3072); g.add_argument('--priv', required=True); g.add_argument('--pub', required=True); g.add_argument('--password', required=True)
    for act in ('enc', 'dec'):
        a = rsp.add_parser(act); a.add_argument('--pub'); a.add_argument('--priv'); a.add_argument('--password'); a.add_argument('--in', dest='infile', required=True); a.add_argument('--out', dest='outfile', required=True)
    s = rsp.add_parser('sign'); s.add_argument('--priv', required=True); s.add_argument('--password', required=True); s.add_argument('--in', dest='infile', required=True); s.add_argument('--sig', required=True)
    v = rsp.add_parser('verify'); v.add_argument('--pub', required=True); v.add_argument('--in', dest='infile', required=True); v.add_argument('--sig', required=True)
    ph = sp.add_parser('hybrid'); hsp = ph.add_subparsers(dest='action', required=True)
    he = hsp.add_parser('enc'); he.add_argument('--pub', required=True); he.add_argument('--in', dest='infile', required=True); he.add_argument('--out', dest='outfile', required=True)
    hd = hsp.add_parser('dec'); hd.add_argument('--priv', required=True); hd.add_argument('--password', required=True); hd.add_argument('--in', dest='infile', required=True); hd.add_argument('--out', dest='outfile', required=True)
    pb = sp.add_parser('bench'); pb.add_argument('--sizes', nargs='+', required=True); pb.add_argument('--modes', nargs='+', choices=['gcm', 'cbc'], default=['gcm', 'cbc']); pb.add_argument('--rsa-bits', nargs='+', type=int, default=[2048, 3072, 4096])
    args = p.parse_args()
    try: {'sym': sym_cmd, 'rsa': rsa_cmd, 'hybrid': hybrid_cmd, 'bench': bench_cmd}[args.cmd](args)
    except (InvalidTag, InvalidSignature) as e:
        logger.error('integrity.error', extra={'extra': {'cmd': args.cmd, 'error': type(e).__name__}})
        print(f"[SECURITY ERROR] Integrity/Auth failed ({type(e).__name__}): tampered data or wrong key", file=sys.stderr); sys.exit(1)
    except Exception as e:
        logger.error('crypto.error', extra={'extra': {'cmd': args.cmd, 'error': str(e)}})
        print(f"[ERROR] {type(e).__name__}: {e}", file=sys.stderr); sys.exit(1)

if __name__ == '__main__': main()
