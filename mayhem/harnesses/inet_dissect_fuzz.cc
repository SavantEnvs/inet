// libFuzzer harness: INET's generic packet dissector over raw frame bytes.
//
// The input is a frame as it arrives on the wire. It is wrapped in a Packet (one BytesChunk) and
// handed to PacketDissector, which walks the registered ProtocolDissectors/ChunkSerializers
// down the protocol stack (exactly what tests/serializer/lib/SerializerTestLib.cc does for each
// pcap record); the dissected chunks are then re-serialized, as in that round-trip test.
//
// Which protocol the frame starts with is fixed per target at compile time (INET_FUZZ_MODE):
//   1 ETHERNET  Protocol::ethernetMac
//   2 IEEE80211 Protocol::ieee80211Mac
//   3 PHY       first byte selects an 802.11 PHY header / radiotap start protocol
//   4 L2L3      first byte selects one of the other link/network-layer start protocols
//
// INET reports malformed input by throwing cRuntimeError (the deserializers' contract, which
// the upstream round-trip test also catches), so std::exception is caught and the input
// rejected; memory errors and UB are caught by ASan/UBSan.
#include <cstdint>
#include <cstddef>
#include <exception>

#include "inet_sim_env.h"

#include "inet/common/Protocol.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/common/packet/dissector/PacketDissector.h"
#include "inet/common/packet/dissector/ProtocolDissectorRegistry.h"

using namespace inet;

#ifndef INET_FUZZ_MODE
#define INET_FUZZ_MODE 1
#endif

#if INET_FUZZ_MODE == 3
static const Protocol *const kStartProtocols[] = {
    &Protocol::ieee80211Radiotap, &Protocol::ieee80211DsssPhy, &Protocol::ieee80211HrDsssPhy,
    &Protocol::ieee80211OfdmPhy, &Protocol::ieee80211ErpOfdmPhy, &Protocol::ieee80211HtPhy,
    &Protocol::ieee80211VhtPhy, &Protocol::ieee80211FhssPhy, &Protocol::ieee80211IrPhy,
};
#elif INET_FUZZ_MODE == 4
static const Protocol *const kStartProtocols[] = {
    &Protocol::ppp, &Protocol::ieee802154, &Protocol::ipv4, &Protocol::ipv6, &Protocol::bmac,
    &Protocol::xmac, &Protocol::csmaCaMac, &Protocol::ackingMac, &Protocol::ethernetPhy,
    &Protocol::apskPhy, &Protocol::genericPhy, &Protocol::ethernetMacNoFcs, &Protocol::ieee80211Mgmt,
};
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
#if INET_FUZZ_MODE == 1
    const Protocol *protocol = &Protocol::ethernetMac;
#elif INET_FUZZ_MODE == 2
    const Protocol *protocol = &Protocol::ieee80211Mac;
#else
    if (size < 1)
        return -1;
    const Protocol *protocol = kStartProtocols[data[0] % (sizeof(kStartProtocols) / sizeof(kStartProtocols[0]))];
    data++;
    size--;
#endif
    // a Packet holds at least one byte of data
    if (size == 0)
        return -1;
    Packet *packet = new Packet("fuzz", makeShared<BytesChunk>(data, size));
    try {
        PacketDissector::ChunkBuilder builder;
        PacketDissector dissector(ProtocolDissectorRegistry::getInstance(), builder);
        dissector.dissectPacket(packet, protocol);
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
    return 0;
}
