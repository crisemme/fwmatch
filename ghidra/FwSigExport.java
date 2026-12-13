// Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
// SPDX-License-Identifier: MIT
// fwmatch — esportazione firme funzioni da un programma Ghidra già analizzato.
// Uso headless: -process <prog> -readOnly -noanalysis -scriptPath <dir> -postScript FwSigExport.java <out.jsonl.gz>
// Formato: riga 1 header JSON; poi una riga JSON per funzione:
//   e=entry, n=nome, t=Thumb(0/1), o=offset istruzioni dall'entry, h=hash istruzione normalizzata,
//   m=hash mnemonico, r=[[idx_istr, target, tipo]] (C call, J flow, R read, W write, D data,
//   P valore a 32 bit letto da literal pool via LDR), s=stringhe referenziate
//@category fwmatch
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.math.BigInteger;
import java.util.*;
import java.util.zip.GZIPOutputStream;

public class FwSigExport extends GhidraScript {
    static final int FORMAT = 1;

    static String js(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    String normOperand(Instruction ins, int i) {
        StringBuilder b = new StringBuilder();
        for (Object o : ins.getOpObjects(i)) {
            if (o instanceof Register) b.append(((Register) o).getName());
            else if (o instanceof Scalar) {
                long v = ((Scalar) o).getUnsignedValue();
                b.append(v > 0xFFFF ? "K" : Long.toHexString(v));
            } else if (o instanceof Address) b.append("A");
            else b.append(o.getClass().getSimpleName().charAt(0));
            b.append(',');
        }
        return b.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1 && args.length != 3) {
            throw new IllegalArgumentException("Expected out.jsonl.gz [literal-low literal-high]");
        }
        long literalLow = args.length == 3 ? Long.decode(args[1]) : 0x20000000L;
        long literalHigh = args.length == 3 ? Long.decode(args[2]) : 0x30000000L;
        if (literalLow < 0 || literalHigh < literalLow || literalHigh > 0x100000000L) {
            throw new IllegalArgumentException("Invalid half-open 32-bit literal range");
        }
        Program p = currentProgram;
        Listing L = p.getListing();
        ReferenceManager rm = p.getReferenceManager();
        Register tmode = p.getRegister("TMode");
        int nf = 0, ni = 0;
        try (Writer w = new OutputStreamWriter(new GZIPOutputStream(new FileOutputStream(args[0])), "UTF-8")) {
            w.write(String.format("{\"format\":%d,\"program\":%s,\"sha256\":%s,\"language\":%s,\"image_base\":%d,\"min\":%d,\"max\":%d}\n",
                FORMAT, js(p.getName()), js(String.valueOf(p.getExecutableSHA256())),
                js(p.getLanguageID().toString()), p.getImageBase().getOffset(),
                p.getMinAddress().getOffset(), p.getMaxAddress().getOffset()));
            for (Function f : p.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (f.isThunk() && f.getBody().getNumAddresses() <= 8) { /* tenuti comunque */ }
                Address e = f.getEntryPoint();
                BigInteger tv = tmode == null ? null : p.getProgramContext().getValue(tmode, e, false);
                int thumb = tv != null && tv.signum() != 0 ? 1 : 0;
                StringBuilder o = new StringBuilder(), h = new StringBuilder(), m = new StringBuilder(),
                              r = new StringBuilder(), s = new StringBuilder();
                Set<String> strings = new TreeSet<>();
                int idx = 0;
                InstructionIterator it = L.getInstructions(f.getBody(), true);
                while (it.hasNext()) {
                    Instruction ins = it.next();
                    StringBuilder tok = new StringBuilder(ins.getMnemonicString()).append(' ');
                    for (int i = 0; i < ins.getNumOperands(); i++) tok.append(normOperand(ins, i)).append(';');
                    if (idx > 0) { o.append(','); h.append(','); m.append(','); }
                    o.append(ins.getAddress().subtract(e));
                    h.append(tok.toString().hashCode());
                    m.append(ins.getMnemonicString().hashCode());
                    for (Reference ref : rm.getReferencesFrom(ins.getAddress())) {
                        if (!ref.getToAddress().isMemoryAddress()) continue;
                        RefType rt = ref.getReferenceType();
                        String k = rt.isCall() ? "C" : rt.isFlow() ? "J" : rt.isWrite() ? "W" : rt.isRead() ? "R" : "D";
                        if (r.length() > 0) r.append(',');
                        r.append('[').append(idx).append(',').append(ref.getToAddress().getOffset())
                         .append(",\"").append(k).append("\"]");
                        // literal pool: il valore puntato (es. indirizzo di una globale) come riferimento 'P'
                        if (k.equals("R") && ins.getMnemonicString().toLowerCase().startsWith("ldr")) {
                            try {
                                long v = p.getMemory().getInt(ref.getToAddress()) & 0xFFFFFFFFL;
                                if (v >= literalLow && v < literalHigh) {
                                    r.append(",[").append(idx).append(',').append(v).append(",\"P\"]");
                                }
                            } catch (Exception ex) { /* pool fuori memoria inizializzata */ }
                        }
                        Data d = L.getDataAt(ref.getToAddress());
                        if (d != null && d.hasStringValue()) {
                            String sv = String.valueOf(d.getValue());
                            strings.add(sv.length() > 64 ? sv.substring(0, 64) : sv);
                        }
                    }
                    idx++;
                }
                for (String sv : strings) { if (s.length() > 0) s.append(','); s.append(js(sv)); }
                w.write(String.format("{\"e\":%d,\"n\":%s,\"t\":%d,\"o\":[%s],\"h\":[%s],\"m\":[%s],\"r\":[%s],\"s\":[%s]}\n",
                    e.getOffset(), js(f.getName()), thumb, o, h, m, r, s));
                nf++; ni += idx;
            }
        }
        println(String.format("FWSIG: %s funzioni=%d istruzioni=%d -> %s", p.getName(), nf, ni, args[0]));
    }
}
