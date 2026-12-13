#!/usr/bin/env bash
# Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
# SPDX-License-Identifier: MIT
set -euo pipefail

usage() {
    echo 'Usage: corpus/build.sh {all|import|seed|export} RAW-BINARY...'
    echo 'Set GHIDRA_HEADLESS, FWMATCH_PROJDIR and FWMATCH_OUT. See docs/corpus.md.'
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
if (( $# < 2 )); then usage >&2; exit 2; fi
stage=$1
shift
case $stage in all|import|seed|export) ;; *) usage >&2; exit 2 ;; esac

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ghidra=${GHIDRA_HEADLESS:-analyzeHeadless}
: "${FWMATCH_PROJDIR:?Set FWMATCH_PROJDIR to a local workspace}"
: "${FWMATCH_OUT:?Set FWMATCH_OUT to a local signature output directory}"
project=${FWMATCH_PROJ:-FWMATCH}
language=${FWMATCH_LANGUAGE:-ARM:LE:32:v7}
base=${FWMATCH_BASE:-0x20005000}
seed=${FWMATCH_SEED:-arm}
literal_low=${FWMATCH_LITERAL_LOW:-0x20000000}
literal_high=${FWMATCH_LITERAL_HIGH:-0x30000000}
export GHIDRA_MAXMEM=${GHIDRA_MAXMEM:-3G}
if [[ $seed != arm && $seed != none ]] ||
   [[ $seed == arm && $language != ARM:LE:32:v7 && ( $stage == all || $stage == seed ) ]] ||
   [[ $stage == seed && $seed == none ]]; then
    echo 'Use arm seeding only with ARM:LE:32:v7, or select FWMATCH_SEED=none for all/export.' >&2
    exit 2
fi
command -v "$ghidra" >/dev/null
mkdir -p -- "$FWMATCH_PROJDIR" "$FWMATCH_OUT"
project_dir=$(cd "$FWMATCH_PROJDIR" && pwd)
out=$(cd "$FWMATCH_OUT" && pwd)
scratch=$(mktemp -d "$out/.fwmatch.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

headless() {
    local marker=$1
    shift
    "$ghidra" "$project_dir" "$project" "$@" 2>&1 | tee "$scratch/session.log"
    if ! grep -Fq -- "$marker" "$scratch/session.log"; then
        echo "Ghidra did not report completion: $marker" >&2
        return 1
    fi
}

names=()
for input in "$@"; do
    [[ -f $input ]] || { echo "Missing input: $input" >&2; exit 2; }
    name=${input##*/}
    stem=${name%.bin}
    stem=${stem%_body}
    for previous in "${names[@]}"; do
        [[ $previous != "$stem" ]] || { echo "Duplicate program stem: $stem" >&2; exit 2; }
    done
    names+=("$stem")
    if [[ $stage != import && ( -e $out/$stem.jsonl.gz || -L $out/$stem.jsonl.gz ) ]]; then
        echo "Signature output already exists: $out/$stem.jsonl.gz" >&2
        exit 2
    fi
done
for input in "$@"; do
    name=${input##*/}
    stem=${name%.bin}
    stem=${stem%_body}
    if [[ $stage == all || $stage == import ]]; then
        absolute=$(cd "$(dirname -- "$input")" && pwd)/$name
        headless 'Import succeeded' -import "$absolute" -loader BinaryLoader -loader-baseAddr "$base" \
            -processor "$language" -analysisTimeoutPerFile "${FWMATCH_TIMEOUT:-7200}" -max-cpu "${FWMATCH_JOBS:-2}"
    fi
    if [[ $seed == arm && ( $stage == all || $stage == seed ) ]]; then
        headless 'FWSEED:' -process "$name" -noanalysis -scriptPath "$here/ghidra" -postScript FwSeed.java
    fi
    if [[ $stage != import ]]; then
        headless 'FWSIG:' -process "$name" -readOnly -noanalysis -scriptPath "$here/ghidra" \
            -postScript FwSigExport.java "$scratch/$stem.jsonl.gz" "$literal_low" "$literal_high"
        [[ -s $scratch/$stem.jsonl.gz ]]
        ln -- "$scratch/$stem.jsonl.gz" "$out/$stem.jsonl.gz"
    fi
done
