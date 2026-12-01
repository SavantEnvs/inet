// libFuzzer harness: INET's packet/chunk API (src/inet/common/packet/), the data structure every
// protocol model and serializer works on: Packet (front/back iterators, peek/pop/insert/remove at
// bit offsets), SliceChunk/SequenceChunk/BytesChunk/BitsChunk conversion and merging, ChunkQueue
// (stream reassembly in TCP/SCTP apps), ReassemblyBuffer (IP/802.11 defragmentation) and
// ReorderBuffer (TCP receive queue, block-ack reordering).
//
// Input: an op stream (FuzzedDataProvider). Chunks are built from input bytes (as BytesChunk or
// BitsChunk); offsets and lengths are input-controlled and bounded by the current lengths, as a
// protocol computes them from header fields. They are whole bytes: a BytesChunk cannot be split
// inside a byte (removeAt/setFrontOffset at a bit offset leaves a BytesChunk that fails INET's own
// MemoryOutputStream assertion on the next peek), and every protocol in INET slices byte data at
// byte offsets. INET reports API misuse
// by throwing cRuntimeError; processing stops at the first exception so no op runs on an object
// left half-updated by one.
// Kept across inputs: only the simulation context (inet_sim_env.h).
#include <cstdint>
#include <cstddef>
#include <exception>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "inet_sim_env.h"

#include "inet/common/packet/ChunkQueue.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/ReassemblyBuffer.h"
#include "inet/common/packet/ReorderBuffer.h"
#include "inet/common/packet/chunk/BitsChunk.h"
#include "inet/common/packet/chunk/BytesChunk.h"

using namespace inet;

static Ptr<const Chunk> makeChunk(FuzzedDataProvider& fdp)
{
    if (fdp.ConsumeBool()) {
        size_t n = fdp.ConsumeIntegralInRange<size_t>(1, 64);
        std::vector<uint8_t> bytes = fdp.ConsumeBytes<uint8_t>(n);
        if (bytes.empty())
            bytes.push_back(0);
        auto chunk = makeShared<BytesChunk>(bytes);
        chunk->markImmutable();
        return chunk;
    }
    size_t n = 8 * fdp.ConsumeIntegralInRange<size_t>(1, 25);
    std::vector<bool> bits;
    for (size_t i = 0; i < n; i++)
        bits.push_back(fdp.ConsumeBool());
    auto chunk = makeShared<BitsChunk>(bits);
    chunk->markImmutable();
    return chunk;
}

static b pickLength(FuzzedDataProvider& fdp, b max)
{
    int64_t m = max.get() / 8;
    if (m <= 0)
        return b(0);
    return B(fdp.ConsumeIntegralInRange<int64_t>(0, m));
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    Packet *packet = new Packet("fuzz");
    ChunkQueue queue("queue");
    ReassemblyBuffer reassembly(B(fdp.ConsumeIntegralInRange<int>(1, 512)));
    ReorderBuffer reorder(b(0));
    try {
        packet->insertAtBack(makeChunk(fdp));
        for (int i = 0; i < 64 && fdp.remaining_bytes() > 0; i++) {
            switch (fdp.ConsumeIntegralInRange<int>(0, 15)) {
                case 0: (void)packet->popAtFront(pickLength(fdp, packet->getDataLength())); break;
                case 1: (void)packet->popAtBack(pickLength(fdp, packet->getDataLength())); break;
                case 2: {
                    b len = pickLength(fdp, packet->getDataLength());
                    b off = pickLength(fdp, packet->getDataLength() - len);
                    auto c = packet->peekDataAt(off, len);
                    if (c != nullptr && len > b(0))
                        (void)c->str();
                    break;
                }
                case 3: packet->insertAtBack(makeChunk(fdp)); break;
                case 4: packet->insertAtFront(makeChunk(fdp)); break;
                case 5: packet->insertAt(makeChunk(fdp), pickLength(fdp, packet->getTotalLength())); break;
                case 6: {
                    b len = pickLength(fdp, packet->getTotalLength());
                    b off = pickLength(fdp, packet->getTotalLength() - len);
                    (void)packet->removeAt(off, len);
                    break;
                }
                case 7: packet->setFrontOffset(pickLength(fdp, packet->getBackOffset())); break;
                case 8: (void)packet->peekAllAsBytes(); break;
                case 9: (void)packet->peekAllAsBits(); break;
                case 10: {
                    reassembly.replace(pickLength(fdp, reassembly.getExpectedLength()), makeChunk(fdp));
                    if (reassembly.isComplete())
                        (void)reassembly.getReassembledData()->str();
                    break;
                }
                case 11: {
                    reorder.replace(pickLength(fdp, b(4096)), makeChunk(fdp));
                    if (reorder.getAvailableDataLength() > b(0))
                        (void)reorder.popAvailableData(fdp.ConsumeBool() ? b(-1) : pickLength(fdp, reorder.getAvailableDataLength()));
                    break;
                }
                case 12: queue.push(fdp.ConsumeBool() ? makeChunk(fdp) : packet->peekAll()); break;
                case 13: if (queue.getLength() > b(0)) (void)queue.pop(pickLength(fdp, queue.getLength())); break;
                case 14: if (queue.getLength() > b(0)) { b len = pickLength(fdp, queue.getLength()); (void)queue.peekAt(pickLength(fdp, queue.getLength() - len), len); } break;
                case 15: { Packet *dup = packet->dup(); (void)dup->peekAll(); delete dup; break; }
            }
        }
        (void)packet->peekAll();
        (void)queue.peekAll();
    }
    catch (const std::exception&) {
    }
    delete packet;
    return 0;
}
