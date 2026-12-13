// Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
// SPDX-License-Identifier: MIT
// fwmatch — seeding di funzioni A32 non trovate dall'auto-analisi (raw binary).
// Cerca prologhi A32 "STMFD sp!,{...,lr}" (E92D4xxx) e "STR lr,[sp,#-4]!" (E52DE004) in zone non definite,
// disassembla in modo ARM e crea la funzione. Inoltre semina funzioni Thumb puntate da literal dispari
// (tabelle di callback/RTX) che iniziano con PUSH {..,lr}. Va eseguito con gli stessi parametri su tutti i firmware del corpus.
// Uso: -process <prog> -noanalysis -scriptPath <dir> -postScript FwSeed.java
//@category fwmatch
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.math.BigInteger;

public class FwSeed extends GhidraScript {
    @Override
    public void run() throws Exception {
        Program p = currentProgram;
        if (!p.getLanguageID().toString().equals("ARM:LE:32:v7")) {
            throw new IllegalArgumentException("FwSeed requires ARM:LE:32:v7");
        }
        Listing L = p.getListing();
        Memory mem = p.getMemory();
        Register tmode = p.getRegister("TMode");
        int before = p.getFunctionManager().getFunctionCount(), seeded = 0, seededT = 0, rounds = 0;
        boolean again = true;
        while (again && rounds < 4) {
            again = false; rounds++;
            for (MemoryBlock b : mem.getBlocks()) {
                if (!b.isInitialized() || !b.isExecute() && !b.isRead()) continue;
                Address a = b.getStart();
                long n = b.getSize() / 4;
                for (long i = 0; i < n; i++, a = a.add(4)) {
                    monitor.checkCancelled();
                    int w = mem.getInt(a);
                    boolean prologue = (w & 0xFFFF4000) == 0xE92D4000 || w == 0xE52DE004;
                    if (!prologue) continue;
                    if (L.getInstructionContaining(a) != null) continue;
                    Data d = L.getDefinedDataContaining(a);
                    if (d != null) continue;
                    DisassembleCommand dc = new DisassembleCommand(a, null, true);
                    dc.setInitialContext(new RegisterValue(tmode, BigInteger.ZERO));
                    if (!dc.applyTo(p, monitor) || L.getInstructionAt(a) == null) continue;
                    if (getFunctionAt(a) == null && new CreateFunctionCmd(a).applyTo(p, monitor)) { seeded++; again = true; }
                }
            }
            // Thumb: solo destinazioni di puntatori a funzione (literal dispari) che iniziano con PUSH {..,lr}
            for (MemoryBlock b : mem.getBlocks()) {
                if (!b.isInitialized()) continue;
                Address a = b.getStart();
                long n = b.getSize() / 4;
                for (long i = 0; i < n; i++, a = a.add(4)) {
                    monitor.checkCancelled();
                    long v = mem.getInt(a) & 0xFFFFFFFFL;
                    if ((v & 1) == 0) continue;
                    Address t;
                    try { t = a.getNewAddress(v & ~1L); } catch (Exception ex) { continue; }
                    if (!mem.contains(t) || L.getInstructionContaining(t) != null || L.getDefinedDataContaining(t) != null) continue;
                    int h = mem.getShort(t) & 0xFFFF;
                    boolean push = (h & 0xFF00) == 0xB500 || (h == 0xE92D && (mem.getShort(t.add(2)) & 0x4000) != 0);
                    if (!push) continue;
                    DisassembleCommand dc = new DisassembleCommand(t, null, true);
                    dc.setInitialContext(new RegisterValue(tmode, BigInteger.ONE));
                    if (!dc.applyTo(p, monitor) || L.getInstructionAt(t) == null) continue;
                    if (getFunctionAt(t) == null && new CreateFunctionCmd(t).applyTo(p, monitor)) { seededT++; again = true; }
                }
            }
            analyzeChanges(p);
        }
        println(String.format("FWSEED: %s funzioni %d -> %d (seed A32 %d, Thumb da puntatori %d, round %d)", p.getName(), before,
            p.getFunctionManager().getFunctionCount(), seeded, seededT, rounds));
    }
}
