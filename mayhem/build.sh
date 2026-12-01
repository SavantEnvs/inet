#!/usr/bin/env bash
#
# mayhem/build.sh — build INET (libINET, sanitized + SanCov-instrumented) with its own
# opp_makemake build, then the fuzz harnesses, their standalone reproducers and the round-trip
# test runner. OMNeT++ (the simulation kernel INET builds on) is prebuilt, uninstrumented, at
# $OMNETPP_ROOT (/opt/toolchains/deps/omnetpp-6.5.0/src, see mayhem/Dockerfile).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${OMNETPP_ROOT:=/opt/toolchains/deps/omnetpp-6.5.0/src}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS OMNETPP_ROOT
export PATH="$OMNETPP_ROOT/bin:$PATH"
# OMNeT++'s configure/setenv contract (opp_featuretool, opp_makemake read these)
export __omnetpp_root_dir="$OMNETPP_ROOT" PYTHONPATH="$OMNETPP_ROOT/python${PYTHONPATH:+:$PYTHONPATH}"
export INET_ROOT="$SRC"

cd "$SRC"

# 1) Feature selection (.oppfeaturestate is generated and gitignored). Everything that parses
#    wire formats stays on (all protocol features are default-enabled); only examples, showcases,
#    tutorials, tests, visualizers and the features needing external libraries/OS access are
#    turned off — none of them carries a serializer or dissector, and they would only lengthen
#    the build.
# Only on a fresh tree: regenerating it on a re-run would touch features.h and recompile all of
# INET (idempotent re-run stays incremental).
if [ ! -f .oppfeaturestate ] || [ ! -f src/inet/features.h ]; then
cp .oppfeaturestate.default .oppfeaturestate
OFF=""
for f in $(grep -o 'id = "[^"]*"' .oppfeatures | cut -d'"' -f2); do
    case "$f" in
        *Examples|*Showcases|*Tutorial|*Tests|Visualization*|VoipStream|OpenMP|NetworkEmulationSupport|Z3GateSchedulingConfigurator)
            OFF="$OFF $f" ;;
    esac
done
# shellcheck disable=SC2086
opp_featuretool disable -f $OFF >/dev/null
rm -f src/inet/features.h
fi

# 2) libINET with the sanitizers + SanCov (fuzzer-no-link) + DWARF 3, via upstream's Makefile.
# UBSan's `enum` check is relaxed (only it): INET's generated message classes (opp_msgc *_m.cc)
# and serializers store raw wire values in enum-typed fields by design (e.g. an unknown
# Ieee80211StatusCode or IcmpType read off the wire), so every non-enumerated value would abort.
# ASan and every other UBSan check stay on and halting.
# libINET's debug info is line tables only (still DWARF 3: file:line backtraces and triage keep
# working): full -g made every whole-archive target ~750 MB (430 MB of it DWARF), which Mayhem's
# libFuzzer stage never started on (tests_run_libfuzz=0, edges=0).
INET_DEBUG_FLAGS="$DEBUG_FLAGS -gline-tables-only"
FUZZ_CFLAGS="-O1 $SANITIZER_FLAGS -fno-sanitize=enum -fsanitize=fuzzer-no-link $INET_DEBUG_FLAGS"
make makefiles >/dev/null
make src/inet/features.h
make -C src MODE=release -j"$MAYHEM_JOBS" CFLAGS_RELEASE="$FUZZ_CFLAGS" CC="$CC" CXX="$CXX" \
    AR_CR="llvm-ar cr" SHARED_LIBS=no
# upstream's own link (SHARED_LIBS=no only affects OMNeT++): src/out/clang-release/libINET.so,
# the whole sanitized + SanCov-instrumented INET, every self-registering serializer, dissector
# and protocol included. The fuzz targets load it like any OMNeT++ simulation does.
LIBDIR="$SRC/src/out/clang-release"
LIBINET="$LIBDIR/libINET.so"
[ -f "$LIBINET" ] || { echo "build.sh: $LIBINET missing" >&2; exit 1; }
rm -f src/out/libINET-fuzz.a src/out/libINET-fuzz.objs src/out/libINET-fuzz.reg.objs

# 3) harnesses
OUT=/mayhem/out/fuzz
mkdir -p "$OUT"
INC="-std=c++17 -I$SRC/src -I$OMNETPP_ROOT/include -I$SRC/mayhem/harnesses -I$SRC/tests/serializer/lib -Wno-overloaded-virtual"
OPPLIB="$OMNETPP_ROOT/lib"
# Each target is a small executable (harness + libFuzzer) over libINET.so, found through a
# $ORIGIN-relative rpath. Static executables carrying all of INET (168-750 MB, up to 1.5M SanCov
# PCs in one binary) built and fuzzed locally but never started libFuzzer on Mayhem
# (tests_run_libfuzz=0, edges_covered=0 on every target, runs 1 and 2). The OMNeT++ archives
# supply what libINET.so does not carry itself (cNullEnvir and the rest of envir the harness uses).
LIBS="-L$LIBDIR -Wl,--no-as-needed -lINET -Wl,--as-needed -Wl,-rpath,\$ORIGIN/src/out/clang-release \
  -Wl,--start-group $OPPLIB/liboppsim.a $OPPLIB/liboppenvir.a $OPPLIB/liboppnedxml.a $OPPLIB/liboppcommon.a -Wl,--end-group \
  -lxml2 -lz -ldl -lpthread"
TESTLIBS="$LIBS"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

build_harness() { # name source extra-flags
    local name="$1" src="$2" extra="$3"
    $CXX -O1 $SANITIZER_FLAGS -fno-sanitize=enum -fsanitize=fuzzer-no-link $DEBUG_FLAGS $INC $extra -c "$src" -o "$OUT/$name.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$name.o" "$OUT/lsan_off.o" $LIBS -o "/mayhem/$name"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$name.o" "$OUT/lsan_off.o" $LIBS -o "/mayhem/$name-standalone"
}
build_harness inet_dissect_ethernet  "$SRC/mayhem/harnesses/inet_dissect_fuzz.cc" "-DINET_FUZZ_MODE=1"
build_harness inet_dissect_ieee80211 "$SRC/mayhem/harnesses/inet_dissect_fuzz.cc" "-DINET_FUZZ_MODE=2"
build_harness inet_dissect_phy       "$SRC/mayhem/harnesses/inet_dissect_fuzz.cc" "-DINET_FUZZ_MODE=3"
build_harness inet_dissect_l2l3      "$SRC/mayhem/harnesses/inet_dissect_fuzz.cc" "-DINET_FUZZ_MODE=4"
build_harness inet_pcap              "$SRC/mayhem/harnesses/inet_pcap_fuzz.cc"    ""
build_harness inet_chunk_deserialize "$SRC/mayhem/harnesses/inet_chunk_deserialize_fuzz.cc" ""
build_harness inet_packet_printer    "$SRC/mayhem/harnesses/inet_packet_printer_fuzz.cc"    ""
build_harness inet_packet_filter     "$SRC/mayhem/harnesses/inet_packet_filter_fuzz.cc"     ""
build_harness inet_text_tables       "$SRC/mayhem/harnesses/inet_text_tables_fuzz.cc"       ""
build_harness inet_packet_api        "$SRC/mayhem/harnesses/inet_packet_api_fuzz.cc"        ""

# 4) Test runner: upstream's serializer round-trip engine (tests/serializer/lib) over the
#    upstream capture corpus (mayhem/test.sh runs it). It loads the same libINET.so: a second,
#    unsanitized INET build would double an already ~1500-file build.
$CXX -O1 $SANITIZER_FLAGS -fno-sanitize=enum $DEBUG_FLAGS $INC -c "$SRC/tests/serializer/lib/SerializerTestLib.cc" -o "$OUT/SerializerTestLib.o"
$CXX -O1 $SANITIZER_FLAGS -fno-sanitize=enum $DEBUG_FLAGS $INC -c "$SRC/mayhem/harnesses/pcap_roundtrip_check.cc" -o "$OUT/pcap_roundtrip_check.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/pcap_roundtrip_check.o" "$OUT/SerializerTestLib.o" "$OUT/lsan_off.o" $TESTLIBS \
    -o /mayhem/pcap_roundtrip_check
echo "build.sh: done"
