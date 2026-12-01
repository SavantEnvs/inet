// libFuzzer harness: INET's per-type chunk deserializers, reached through the public
// Chunk::deserialize(MemoryInputStream&, type) entry point that every protocol module uses when
// it peeks a header of a known type off a received packet.
//
// Many serializers (BGP, OSPFv2/v3, RIP, PIM, EIGRP, AODV, DYMO, GPSR, DHCP, RTP/RTCP, IGMP,
// gPTP, SCTP chunks, TLV options...) are not reachable from the frame dissectors, or only behind
// checks; this target dispatches to every registered type directly.
//
// Input: 2 bytes (little-endian) select a type from the sorted list of registered chunk types
// that have a concrete factory (ChunkSerializerRegistry::getRegisteredTypeNames(), the list the
// upstream round-trip test tests/serializer/lib/ChunkRoundTripTest.cc walks); the rest is the
// wire data. The deserialized chunk is serialized again, as in that test.
// Kept across inputs: the read-only type list built in LLVMFuzzerInitialize.
#include <cstdint>
#include <cstddef>
#include <exception>
#include <set>
#include <string>
#include <typeinfo>
#include <vector>

#include "inet_sim_env.h"

#include "inet/common/MemoryInputStream.h"
#include "inet/common/MemoryOutputStream.h"
#include "inet/common/packet/chunk/Chunk.h"
#include "inet/common/packet/serializer/ChunkSerializerRegistry.h"

using namespace inet;
using namespace omnetpp;

static std::vector<const std::type_info *> g_types;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    cLog::logLevel = LOGLEVEL_OFF;
    // structural chunks: no wire form of their own (same as upstream's chunkSkipTypes)
    static const std::set<std::string> skip = {
        "inet::EmptyChunk", "inet::SliceChunk", "inet::SequenceChunk", "inet::StreamBufferChunk",
    };
    for (const auto& name : ChunkSerializerRegistry::getInstance().getRegisteredTypeNames()) {
        if (skip.count(name))
            continue;
        cObjectFactory *factory = cObjectFactory::find(name.c_str());
        if (factory == nullptr || factory->isAbstract())
            continue;
        cObject *obj = factory->createOne();
        g_types.push_back(&typeid(*obj));
        delete obj;
    }
    if (g_types.empty()) {
        fprintf(stderr, "inet_chunk_deserialize: no registered chunk types\n");
        abort();
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return -1;
    const std::type_info& type = *g_types[(data[0] | (data[1] << 8)) % g_types.size()];
    std::vector<uint8_t> bytes(data + 2, data + size);
    try {
        MemoryInputStream in(bytes);
        auto chunk = Chunk::deserialize(in, type);
        if (chunk != nullptr) {
            MemoryOutputStream out;
            Chunk::serialize(out, chunk);
        }
    }
    catch (const std::exception&) {
    }
    return 0;
}
