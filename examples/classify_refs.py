#!/usr/bin/env python3
# Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
# SPDX-License-Identifier: MIT
"""Classificazione dei riferimenti esterni del codice SQ6EMM (705 v17) e matrice delle corrispondenze.

Input:  svc/ext_by_root.tsv (SvcMap.java), svc/closure.tsv, match_vN/resolve.tsv (fwmatch), overrides.tsv (manuale)
Output: matrix.tsv (una riga per riferimento), services.tsv (una riga per servizio ICAP), stdout riepilogo.

Categoria primaria (precedenza): override manuale > LOADER_ONLY > PLATFORM_SPECIFIC > ICAP_CORE > NATIVE_UI > UNKNOWN.
Colonne separate: platform (COMMON|SPECIFIC_705|?), tx, method e confidence (fwmatch), status:
  UNRESOLVED | AUTO_MATCHED | MANUALLY_VERIFIED | IMPLEMENTED | TESTED | NOT_APPLICABLE.
Solo overrides.tsv può portare uno stato oltre AUTO_MATCHED.
"""
import argparse, collections, csv, os, sys

SVC_ORDER = ('print set_line clear f_open f_read f_write f_close sleep_ms yield tick_ms mem_info radio_state '
             'should_stop task_id heap clock_now audio_read audio_rate decode_out tx_begin tx_audio_write tx_end '
             'net_status net_open net_send net_recv net_close net_error popup remove mode').split()
NET = {f'svc.{n}' for n in SVC_ORDER if n.startswith('net_')}
LOADER = {'hook.0x2009645c'}
PRODUCERS = set()           # chiusura del loader .APP SQ6EMM (setup tabella, scansione Apps, caricamento)
TX_ROOTS_PREFIX = ('svc.tx_', 'txhook.', 'tx.')
STATUSES = ('UNRESOLVED', 'AUTO_MATCHED', 'MANUALLY_VERIFIED', 'IMPLEMENTED', 'TESTED', 'NOT_APPLICABLE')


def load_tsv(path):
    with open(path) as f:
        return list(csv.DictReader(f, delimiter='\t'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('svcdir'); ap.add_argument('resolve'); ap.add_argument('outdir')
    ap.add_argument('--overrides', help='TSV target<TAB>category<TAB>platform<TAB>target_7300<TAB>status<TAB>nota (verifiche manuali; status in STATUSES)')
    a = ap.parse_args()
    ext = load_tsv(os.path.join(a.svcdir, 'ext_by_root.tsv'))
    res = {int(r['a_addr'], 16): r for r in load_tsv(a.resolve)}
    ov = {}
    if a.overrides and os.path.exists(a.overrides):
        for r in load_tsv(a.overrides):
            ov[int(r['target'], 16)] = r
    global PRODUCERS
    PRODUCERS = set()
    sp = os.path.join(a.svcdir, 'shared_state.tsv')
    if os.path.exists(sp):
        for r in load_tsv(sp):
            if r['level'] == 'exact_w' and not r['producer'].startswith('svc.') and r['producer'] not in LOADER:
                PRODUCERS.add(r['producer'])
    PRODUCERS |= {r for e in ext for r in e['roots'].split(',') if r.startswith('rt.')}
    print('produttori promossi a ICAP_CORE:', ' '.join(sorted(PRODUCERS)))
    rows, stat = [], collections.Counter()
    for e in ext:
        t = int(e['target'], 16)
        roots = set(e['roots'].split(','))
        svc = {r for r in roots if r.startswith('svc.')}
        tx = any(r.startswith(TX_ROOTS_PREFIX) for r in roots)
        hooks = {r for r in roots if r.startswith('hook.')} - LOADER
        loader = bool(roots & LOADER)
        tbl = {r for r in roots if r.startswith('tbl.')}
        rr = res.get(t, {})
        b = rr.get('b_addr', '')
        platform = 'COMMON' if b else '?'
        if t >= 0x207e0000:
            cat, why = 'UNKNOWN', 'regione fuori immagine 0x207e0000+ (0x2084xxxx): natura non determinata'
        elif svc and svc <= NET and not tx:
            cat, why = 'PLATFORM_SPECIFIC', 'solo servizi rete WLAN (705)'
            platform = 'SPECIFIC_705'
        elif svc or tx:
            cat, why = 'ICAP_CORE', 'raggiunto da servizi: ' + ','.join(sorted(r[4:] for r in svc)) + (' +TX' if tx else '')
        elif roots & PRODUCERS:
            cat, why = 'ICAP_CORE', 'dipendenza indiretta: produttore di stato letto dai servizi (' + ','.join(sorted(roots & PRODUCERS)) + ')'
        elif hooks:
            cat, why = 'NATIVE_UI', 'raggiunto da hook UI/DSP: ' + ','.join(sorted(h[5:] for h in hooks))[:120]
        elif loader and not tbl:
            cat, why = 'LOADER_ONLY', 'solo chiusura loader .APP (da confermare: runtime condiviso?)'
        else:
            cat, why = 'UNKNOWN', 'tabelle di puntatori non attribuite: ' + ','.join(sorted(tbl))[:80]
        status = 'AUTO_MATCHED' if b else 'UNRESOLVED'
        if cat in ('LOADER_ONLY', 'PLATFORM_SPECIFIC'):
            status = 'NOT_APPLICABLE'
        if t in ov:
            o = ov[t]
            cat = o.get('category') or cat
            platform = o.get('platform') or platform
            why = 'MANUALE: ' + o.get('nota', '')
            if o.get('target_7300'):
                b = o['target_7300']
            status = o.get('status') or status
        if status not in STATUSES:
            raise SystemExit(f'stato non valido {status} per {t:#x}')
        stat[cat] += 1
        rows.append((f'{t:#010x}', e['kind'], cat, platform, 'TX' if tx else '', b, rr.get('method', ''),
                     rr.get('confidence', ''), status, why, e['roots'][:200]))
    os.makedirs(a.outdir, exist_ok=True)
    with open(os.path.join(a.outdir, 'matrix.tsv'), 'w') as f:
        f.write('target_705\tkind\tcategory\tplatform\ttx\ttarget_7300\tmethod\tconfidence\tstatus\treason\troots\n')
        for r in rows:
            f.write('\t'.join(map(str, r)) + '\n')
    # vista per servizio: dipendenze esterne e stato di traduzione
    per = collections.defaultdict(lambda: collections.Counter())
    for r in rows:
        for root in r[10].split(','):
            if root.startswith('svc.'):
                k = 'calls' if 'CALL' in r[1] else 'data'
                per[root[4:]][k] += 1
                per[root[4:]][k + '_ok' if r[5] else k + '_open'] += 1
    with open(os.path.join(a.outdir, 'services.tsv'), 'w') as f:
        f.write('service\tcalls\tcalls_tradotte\tdata\tdata_tradotti\tnote\n')
        for s in SVC_ORDER:
            c = per.get(s, collections.Counter())
            f.write(f"{s}\t{c['calls']}\t{c['calls_ok']}\t{c['data']}\t{c['data_ok']}\t\n")
    print(dict(stat))
    print('stati:', dict(collections.Counter((r[2], r[8]) for r in rows)))
    print('per servizio (calls tradotte/tot, data tradotti/tot):')
    for s in SVC_ORDER:
        c = per.get(s)
        if c:
            print(f"  {s:15s} {c['calls_ok']}/{c['calls']}  {c['data_ok']}/{c['data']}")


if __name__ == '__main__':
    sys.exit(main())
