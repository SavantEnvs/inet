// Functional oracle runner: upstream's serializer round-trip test engine
// (tests/serializer/lib/SerializerTestLib.cc, testPcapSerialization) outside opp_test.
//
// usage: pcap_roundtrip_check <hasFcs 0|1> <capture.pcap>
// Dissects every record of the capture, re-serializes it and compares it byte-by-byte with the
// original. Prints "ROUNDTRIP PASS <file>" iff every frame round-trips exactly, else
// "ROUNDTRIP FAIL <file>" (and the engine's per-frame warnings); exit 0 / 1 accordingly.
#include <cstdio>
#include <cstdlib>
#include <exception>

#include "inet_sim_env.h"
#include "SerializerTestLib.h"

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <hasFcs 0|1> <capture.pcap>\n", argv[0]);
        return 2;
    }
    inet_fuzz::setUpSimulation(true);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_WARN;
    bool ok = false;
    try {
        inet::beginSerializerCoverage();
        ok = inet::testPcapSerialization(argv[2], atoi(argv[1]) != 0);
    }
    catch (const std::exception& e) {
        printf("exception: %s\n", e.what());
        ok = false;
    }
    printf("ROUNDTRIP %s %s\n", ok ? "PASS" : "FAIL", argv[2]);
    fflush(stdout);
    return ok ? 0 : 1;
}
