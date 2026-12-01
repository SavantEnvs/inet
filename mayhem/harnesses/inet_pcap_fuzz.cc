// libFuzzer harness: a pcap capture file through INET's PcapReader, then each record through
// the generic PacketDissector and back through the serializers (the per-record flow of
// tests/serializer/lib/SerializerTestLib.cc testPcapSerialization()).
//
// PcapReader only reads from a path, so the input is written to a private temp file under
// $TMPDIR (removed afterwards). Malformed input is reported by cRuntimeError (caught).
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <unistd.h>

#include "inet_sim_env.h"

#include "inet/common/packet/Packet.h"
#include "inet/common/packet/dissector/PacketDissector.h"
#include "inet/common/packet/dissector/ProtocolDissectorRegistry.h"
#include "inet/common/packet/recorder/PcapReader.h"

using namespace inet;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *tmpdir = getenv("TMPDIR");
    std::string path = std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/inet_pcap_fuzz.XXXXXX";
    int fd = mkstemp(&path[0]);
    if (fd < 0)
        return 0;
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0)
            break;
        off += n;
    }
    close(fd);
    try {
        PcapReader reader;
        reader.openPcap(path.c_str(), nullptr);
        for (int i = 0; i < 64; i++) {
            Packet *packet = reader.readPacket().second;
            if (packet == nullptr)
                break;
            try {
                PacketDissector::ChunkBuilder builder;
                PacketDissector dissector(ProtocolDissectorRegistry::getInstance(), builder);
                dissector.dissectPacket(packet);
                const auto& content = builder.getContent();
                if (content != nullptr) {
                    Packet rebuilt("rebuilt");
                    rebuilt.insertAtBack(content);
                    (void)rebuilt.peekAllAsBytes();
                }
            }
            catch (const std::exception&) {
            }
            delete packet;
        }
        reader.closePcap();
    }
    catch (const std::exception&) {
    }
    unlink(path.c_str());
    return 0;
}
