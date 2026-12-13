#!/usr/bin/env python3
# Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
# SPDX-License-Identifier: MIT
"""fwmatch — corrispondenze fra due firmware della stessa famiglia (es. IC-705 1.41 -> IC-7300 1.42).

Input: due database di firme prodotti da ghidra/FwSigExport.java (jsonl.gz).
Output (directory): functions.tsv, data.tsv, resolve.tsv (se --resolve), truth.tsv (se --truth), summary.json.

Metodi di match funzioni, in ordine di affidabilità:
  exact   sequenza di istruzioni normalizzate identica e unica in entrambi (len >= MIN_EXACT)
  mnem    sequenza di mnemonici identica e unica in entrambi (len >= MIN_MNEM)
  strings insieme di stringhe referenziate identico e unico, dimensioni compatibili
  cg      propagazione sul call graph (callee/caller di coppie già note) con similarità >= soglia
  callpos chiamate in posizione allineata dentro coppie già note
  gram    candidati da n-grammi di mnemonici condivisi + similarità
  fuzzy   solo in resolve, per indirizzi rimasti senza corrispondenza
Indirizzi dati e codice interno vengono derivati allineando le istruzioni delle coppie note.
Nessuna dipendenza esterna. Solo lettura degli input.
"""
import argparse, bisect, collections, difflib, gzip, json, logging, os, sys, time

log = logging.getLogger('fwmatch')
MIN_EXACT, MIN_MNEM = 4, 8
CG_MIN, CG_MARGIN = 0.60, 0.08
FUZZY_MIN, FUZZY_MARGIN = 0.70, 0.10
VERSION = '0.1.0'


class Func:
    __slots__ = ('e', 'n', 't', 'o', 'h', 'm', 'r', 's', 'callees', 'callers')

    def __init__(self, d):
        self.e, self.n, self.t = d['e'], d['n'], d['t']
        self.o, self.h, self.m = d['o'], d['h'], d['m']
        self.r = [tuple(x) for x in d['r']]
        self.s = frozenset(d['s'])
        self.callees, self.callers = [], []

    @property
    def end(self):
        return self.e + (self.o[-1] + 4 if self.o else 0)


class SigDB:
    def __init__(self, path):
        self.path = path
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            self.header = json.loads(f.readline())
            if self.header.get('format') != 1:
                raise SystemExit(f'{path}: formato non supportato {self.header.get("format")}')
            self.funcs = {}
            for line in f:
                fn = Func(json.loads(line))
                self.funcs[fn.e] = fn
        self.entries = sorted(self.funcs)
        for fn in self.funcs.values():
            seen = set()
            for _, tgt, k in fn.r:
                if k == 'C' and tgt in self.funcs and tgt not in seen:
                    seen.add(tgt); fn.callees.append(tgt)
                    self.funcs[tgt].callers.append(fn.e)
        log.info('%s: %s, %d funzioni, %d istruzioni', path, self.header['program'],
                 len(self.funcs), sum(len(f.o) for f in self.funcs.values()))

    def containing(self, addr):
        """(funzione, indice istruzione) che contiene addr, o (None, None)."""
        i = bisect.bisect_right(self.entries, addr) - 1
        while i >= 0:
            fn = self.funcs[self.entries[i]]
            if fn.e <= addr < fn.end:
                k = bisect.bisect_right(fn.o, addr - fn.e) - 1
                return fn, k
            if self.entries[i] < addr - 0x10000:
                break
            i -= 1
        return None, None


def unique_keys(db, keyf, exclude):
    c, where = collections.Counter(), {}
    for fn in db.funcs.values():
        if fn.e in exclude:
            continue
        k = keyf(fn)
        if k is None:
            continue
        c[k] += 1; where[k] = fn.e
    return {k: where[k] for k, n in c.items() if n == 1}


def similarity(a, b):
    if not a.h or not b.h:
        return 0.0
    sm = difflib.SequenceMatcher(None, a.h, b.h, autojunk=False)
    if sm.real_quick_ratio() < CG_MIN or sm.quick_ratio() < CG_MIN:
        return 0.0
    return sm.ratio()


class Matcher:
    def __init__(self, A, B):
        self.A, self.B = A, B
        self.fmap, self.rev = {}, {}  # A.e -> (B.e, metodo, confidenza)

    def add(self, a, b, how, conf):
        if a in self.fmap or b in self.rev:
            return False
        self.fmap[a] = (b, how, round(conf, 3)); self.rev[b] = a
        return True

    def keyed_pass(self, how, conf, keyf):
        ka = unique_keys(self.A, keyf, self.fmap)
        kb = unique_keys(self.B, keyf, self.rev)
        n = 0
        for k, a in ka.items():
            b = kb.get(k)
            if b is not None and self.A.funcs[a].t == self.B.funcs[b].t and self.add(a, b, how, conf):
                n += 1
        log.info('pass %-7s: +%d (totale %d)', how, n, len(self.fmap))

    def propagate(self):
        queue = collections.deque(self.fmap.items())
        n = 0
        while queue:
            a, (b, _, conf) = queue.popleft()
            fa, fb = self.A.funcs[a], self.B.funcs[b]
            for rel in ('callees', 'callers'):
                ca = [x for x in getattr(fa, rel) if x not in self.fmap]
                cb = [x for x in getattr(fb, rel) if x not in self.rev]
                if not ca or not cb or len(ca) * len(cb) > 400:
                    continue
                for x in ca:
                    scores = sorted(((similarity(self.A.funcs[x], self.B.funcs[y]), y) for y in cb
                                     if self.B.funcs[y].t == self.A.funcs[x].t and y not in self.rev), reverse=True)
                    if not scores or scores[0][0] < CG_MIN:
                        continue
                    if len(scores) > 1 and scores[0][0] - scores[1][0] < CG_MARGIN:
                        continue
                    s, y = scores[0]
                    c2 = min(conf, 0.95) * s
                    if self.add(x, y, 'cg', c2):
                        n += 1; queue.append((x, self.fmap[x]))
        log.info('pass %-7s: +%d (totale %d)', 'cg', n, len(self.fmap))
        return n

    def gram_pass(self, n=4, min_len=12, top=4, common=40):
        """Candidati per n-grammi di mnemonici condivisi (indice invertito), poi similarità piena."""
        def grams(fn):
            m = fn.m
            return {hash(tuple(m[i:i + n])) for i in range(len(m) - n + 1)}
        index = collections.defaultdict(list)
        for fb in self.B.funcs.values():
            if fb.e not in self.rev and len(fb.m) >= min_len:
                for g in grams(fb):
                    index[g].append(fb.e)
        index = {g: v for g, v in index.items() if len(v) <= common}
        props = []
        for fa in sorted(self.A.funcs.values(), key=lambda f: -len(f.m)):
            if fa.e in self.fmap or len(fa.m) < min_len:
                continue
            c = collections.Counter()
            for g in grams(fa):
                for y in index.get(g, ()):
                    c[y] += 1
            scored = sorted(((similarity(fa, self.B.funcs[y]), y) for y, _ in c.most_common(top)
                             if y not in self.rev and self.B.funcs[y].t == fa.t), reverse=True)
            if not scored or scored[0][0] < FUZZY_MIN:
                continue
            if len(scored) > 1 and scored[0][0] - scored[1][0] < FUZZY_MARGIN:
                continue
            props.append((scored[0][0], fa.e, scored[0][1]))
        # accettazione in ordine di similarità; conflitti risolti a favore del punteggio più alto
        n_ok = sum(self.add(a, b, 'gram', s * 0.85) for s, a, b in sorted(props, reverse=True))
        log.info('pass %-7s: +%d (totale %d)', 'gram', n_ok, len(self.fmap))
        return n_ok

    def run(self):
        self.keyed_pass('exact', 1.0, lambda f: (f.t, tuple(f.h)) if len(f.h) >= MIN_EXACT else None)
        self.keyed_pass('mnem', 0.9, lambda f: (f.t, tuple(f.m)) if len(f.m) >= MIN_MNEM else None)
        self.keyed_pass('strings', 0.85, lambda f: (f.t, f.s) if len(f.s) >= 2 else None)
        self.align = {}
        self.propagate(); self.callpos_pass()
        for _ in range(4):
            n = self.gram_pass()
            n += self.propagate()
            n += self.callpos_pass()
            if not n:
                break
        self.build_alignments()

    # ---- allineamento istruzioni e mappa dati -------------------------------------------
    @staticmethod
    def align_pairs(fa, fb):
        """Allinea per istruzioni normalizzate; nei buchi riallinea per mnemonico (tollera registri/immediati)."""
        pairs = {}
        blocks = difflib.SequenceMatcher(None, fa.h, fb.h, autojunk=False).get_matching_blocks()
        pi = pj = 0
        for i, j, size in blocks:
            if i > pi and j > pj:  # buco su entrambi i lati: allineamento per mnemonico
                for gi, gj, gs in difflib.SequenceMatcher(None, fa.m[pi:i], fb.m[pj:j], autojunk=False).get_matching_blocks():
                    for k in range(gs):
                        pairs[pi + gi + k] = pj + gj + k
            for k in range(size):
                pairs[i + k] = j + k
            pi, pj = i + size, j + size
        return pairs

    def get_align(self, a):
        if a not in self.align:
            self.align[a] = self.align_pairs(self.A.funcs[a], self.B.funcs[self.fmap[a][0]])
        return self.align[a]

    def callpos_pass(self):
        """Chiamate in posizione allineata dentro coppie note -> coppia di callee (evidenza forte)."""
        done, total = set(), 0
        while True:
            added = 0
            for a in list(self.fmap):
                if a in done:
                    continue
                done.add(a)
                b, _, conf = self.fmap[a]
                fa, fb = self.A.funcs[a], self.B.funcs[b]
                cb = {}
                for idx, tgt, k in fb.r:
                    if k == 'C' and tgt in self.B.funcs:
                        cb.setdefault(idx, tgt)
                pairs = self.get_align(a)
                for idx, tgt, k in fa.r:
                    if k != 'C' or tgt not in self.A.funcs or idx not in pairs:
                        continue
                    y = cb.get(pairs[idx])
                    if y is None or self.A.funcs[tgt].t != self.B.funcs[y].t:
                        continue
                    if self.add(tgt, y, 'callpos', min(conf, 0.97) * 0.97):
                        added += 1
            total += added
            if not added:
                break
        log.info('pass %-7s: +%d (totale %d)', 'callpos', total, len(self.fmap))
        return total

    def build_alignments(self):
        votes = collections.defaultdict(collections.Counter)
        for a, (b, _, _) in self.fmap.items():
            fa, fb = self.A.funcs[a], self.B.funcs[b]
            pairs = self.get_align(a)
            ra, rb = collections.defaultdict(list), collections.defaultdict(list)
            for idx, tgt, k in fa.r:
                ra[idx].append((k, tgt))
            for idx, tgt, k in fb.r:
                rb[idx].append((k, tgt))
            for i, j in pairs.items():
                la, lb = ra.get(i), rb.get(j)
                if not la or not lb or len(la) != len(lb):
                    continue
                for (ka, ta), (kb, tb) in zip(la, lb):
                    if ka == kb and ka in 'RWDP' and ta not in self.A.funcs:
                        votes[ta][tb] += 1
        self.dmap = {}
        for ta, c in votes.items():
            (tb, n), total = c.most_common(1)[0], sum(c.values())
            self.dmap[ta] = (tb, n, total)
        log.info('dati mappati: %d indirizzi', len(self.dmap))

    def map_code(self, addr):
        fa, idx = self.A.containing(addr)
        if fa is None or fa.e not in self.fmap:
            return None
        b, how, conf = self.fmap[fa.e]
        fb = self.B.funcs[b]
        delta = addr - (fa.e + fa.o[idx])
        pairs = self.get_align(fa.e)
        if idx in pairs:
            return fb.e + fb.o[pairs[idx]] + delta, f'code/{how}', conf, fa.n, fb.n
        return None  # istruzione non allineata: non indovinare

    def fuzzy(self, fa):
        best = []
        lo, hi = len(fa.h) * 0.7, len(fa.h) * 1.43
        for fb in self.B.funcs.values():
            if fb.e in self.rev or fb.t != fa.t or not (lo <= len(fb.h) <= hi):
                continue
            s = similarity(fa, fb)
            if s >= FUZZY_MIN:
                best.append((s, fb.e))
        best.sort(reverse=True)
        if not best or (len(best) > 1 and best[0][0] - best[1][0] < FUZZY_MARGIN):
            return None, best[:3]
        return best[0], best[:3]

    def resolve(self, addr):
        if addr in self.fmap:
            b, how, conf = self.fmap[addr]
            return b, f'func/{how}', conf, ''
        mc = self.map_code(addr)
        if mc:
            return mc[0], mc[1], mc[2], f'{mc[3]}->{mc[4]}'
        if addr in self.dmap:
            tb, n, total = self.dmap[addr]
            return tb, 'data/votes', round(n / total * min(1.0, n / 3), 3), f'{n}/{total} voti'
        fa = self.A.funcs.get(addr)
        if fa is not None:
            hit, cand = self.fuzzy(fa)
            if hit:
                return hit[1], 'func/fuzzy', round(hit[0] * 0.8, 3), 'candidati ' + ' '.join(f'{e:#x}:{s:.2f}' for s, e in cand)
            return None, 'unresolved', 0, 'ambiguo ' + ' '.join(f'{e:#x}:{s:.2f}' for s, e in cand)
        return None, 'unresolved', 0, ''


def read_addrs(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.split('#')[0].strip()
            if not line or line.lower().startswith(('target', 'a_addr', 'addr')):
                continue
            cols = line.split('\t') if '\t' in line else line.split()
            out.append((int(cols[0], 16), cols[1:]))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--version', action='version', version=f'fwmatch {VERSION}')
    ap.add_argument('a', help='DB firme sorgente (es. 705)')
    ap.add_argument('b', help='DB firme destinazione (es. 7300)')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--resolve', help='file con indirizzi sorgente da tradurre (prima colonna hex)')
    ap.add_argument('--truth', action='append', default=[],
                    help='TSV di regressione a_addr<TAB>b_addr[<TAB>nota]; ripetibile. Mai usato come seed')
    ap.add_argument('--seed', action='append', default=[],
                    help='TSV di training: coppie di FUNZIONI verificate usate come ancore prima del match; ripetibile')
    ap.add_argument('-v', '--verbose', action='store_true')
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    t0 = time.time()
    A, B = SigDB(a.a), SigDB(a.b)
    M = Matcher(A, B)
    def pairs(paths, label):
        rows = []
        for path in paths:
            try:
                entries = [(x, int(extra[0], 16), extra[1:], path)
                           for x, extra in read_addrs(path)]
            except (OSError, ValueError, IndexError) as exc:
                ap.error(f'{label} {path}: invalid or unreadable pair table ({exc})')
            if not entries:
                ap.error(f'{label} {path}: no pairs')
            rows.extend(entries)
        return rows

    seeds = pairs(a.seed, 'training')
    truth = pairs(a.truth, 'regression')
    for index, side in ((0, 'source'), (1, 'destination')):
        overlap = {row[index] for row in seeds} & {row[index] for row in truth}
        if overlap:
            addresses = ', '.join(hex(addr) for addr in sorted(overlap))
            ap.error(f'{side} endpoint overlap between training and regression: {addresses}')
    os.makedirs(a.out, exist_ok=True)
    for x, y, _, _ in seeds:
        if x in A.funcs and y in B.funcs:
            M.add(x, y, 'seed', 1.0)
        else:
            log.warning('seed %#x->%#x ignorato: non sono entry di funzione nei due DB', x, y)
    M.run()
    with open(os.path.join(a.out, 'functions.tsv'), 'w') as f:
        f.write('a_entry\tb_entry\tmethod\tconfidence\ta_name\tb_name\ta_len\tb_len\n')
        for x, (y, how, conf) in sorted(M.fmap.items()):
            f.write(f'{x:#010x}\t{y:#010x}\t{how}\t{conf}\t{A.funcs[x].n}\t{B.funcs[y].n}\t{len(A.funcs[x].h)}\t{len(B.funcs[y].h)}\n')
    with open(os.path.join(a.out, 'data.tsv'), 'w') as f:
        f.write('a_addr\tb_addr\tvotes\ttotal\n')
        for x, (y, n, t) in sorted(M.dmap.items()):
            f.write(f'{x:#010x}\t{y:#010x}\t{n}\t{t}\n')
    summary = {'version': VERSION, 'a': A.header, 'b': B.header, 'functions_a': len(A.funcs), 'functions_b': len(B.funcs),
               'matched': len(M.fmap), 'by_method': dict(collections.Counter(v[1] for v in M.fmap.values())),
               'data_mapped': len(M.dmap)}
    rc = 0
    if a.resolve:
        rows, st = [], collections.Counter()
        for addr, extra in read_addrs(a.resolve):
            b, how, conf, ev = M.resolve(addr)
            st[how.split('/')[0] if b is not None else 'unresolved'] += 1
            rows.append(f'{addr:#010x}\t{"" if b is None else f"{b:#010x}"}\t{how}\t{conf}\t{ev}\t' + '\t'.join(extra))
        with open(os.path.join(a.out, 'resolve.tsv'), 'w') as f:
            f.write('a_addr\tb_addr\tmethod\tconfidence\tevidence\textra\n' + '\n'.join(rows) + '\n')
        summary['resolve'] = dict(st)
    if a.truth:
        ok = bad = miss = 0; lines = []
        for addr, want, note, path in truth:
            b, how, conf, ev = M.resolve(addr)
            res = 'OK' if b == want else ('MISS' if b is None else 'WRONG')
            ok += res == 'OK'; bad += res == 'WRONG'; miss += res == 'MISS'
            lines.append(f'{res}\t{addr:#010x}\t{want:#010x}\t{"" if b is None else f"{b:#010x}"}\t{how}\t{conf}\t'
                         + ' '.join(note) + f'\t{os.path.basename(path)}')
        with open(os.path.join(a.out, 'truth.tsv'), 'w') as f:
            f.write('\n'.join(lines) + '\n')
        summary['truth'] = {'ok': ok, 'wrong': bad, 'missing': miss}
        if bad or miss:
            rc = 2
    summary['seconds'] = round(time.time() - t0, 1)
    with open(os.path.join(a.out, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=1)
    print(json.dumps({k: v for k, v in summary.items() if k not in ('a', 'b')}))
    return rc


if __name__ == '__main__':
    sys.exit(main())
