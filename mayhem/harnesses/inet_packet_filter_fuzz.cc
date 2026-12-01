// libFuzzer harness: INET's PacketFilter (src/inet/common/packet/PacketFilter.cc), the packet
// filter INET's recorders, visualizers and statistic filters apply to every packet. For a
// filter expression, matches() dissects the packet and INET's DynamicExpressionResolver looks up
// protocols, chunk classes and their fields (through the class descriptors) in the dissected
// chunks, so the fuzzed packet drives both the dissectors and the resolver.
//
// The expression is simulation configuration (trusted ini/NED parameter), so it is NOT fuzzed:
// the first input byte selects one from a fixed table of filter expressions and name patterns
// taken from upstream's own ini files (examples/, showcases/, tests/). The expression text is
// parsed by OMNeT++'s expression parser (a separate project, uninstrumented here), whose lexer
// crashes on some malformed texts (SEGV in flex's yy_get_next_buffer via
// cDynamicExpression::parse) — fuzzing it would only re-find that OMNeT++ bug.
// The rest of the input is an Ethernet frame (PacketProtocolTag ethernetMac, as a received
// frame carries).
// Kept across inputs: the simulation context (inet_sim_env.h) and one parsed PacketFilter per
// table entry, built in LLVMFuzzerInitialize. matches() clears its per-packet chunk maps on each
// call, so no state from one packet reaches the next.
#include <cstdint>
#include <cstddef>
#include <exception>
#include <vector>

#include "inet_sim_env.h"

#include "inet/common/Protocol.h"
#include "inet/common/ProtocolTag_m.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/PacketFilter.h"
#include "inet/common/packet/chunk/BytesChunk.h"

using namespace inet;

static const char *const kExpressions[] = {
    "has(ArpPacket)",
    "has(udp) && udp.srcPort == 1000",
    "has(TcpHeader) && has(Ipv4Header) && Ipv4Header.totalLengthField-Ipv4Header.headerLength-TcpHeader.headerLength > 0B",
    "totalLength == 1B",
    "has(GptpSync) && GptpSync.domainNumber == 0",
    "(has(GptpSync) && GptpSync.domainNumber == 1) || (has(GptpFollowUp) && GptpFollowUp.domainNumber == 1)",
    "has(ipv4) && ipv4.destAddress.str() =~ \"10.*\"",
    "has(Ipv4Header) && Ipv4Header.timeToLive > 32",
    "has(EthernetMacHeader) && EthernetMacHeader.typeOrLength == 0x0800",
    "has(icmp) || has(icmpv6)",
    "pk.name == \"fuzz\" && has(ethernetmac)",
    "has(Ipv6Header) && Ipv6Header.hopLimit < 255",
    "has(TcpHeader) && TcpHeader.synBit",
    "has(UdpHeader) && UdpHeader.destPort == 53",
    "has(Ieee8021qTagEpdHeader) && Ieee8021qTagEpdHeader.pcp == 7",
    "has(SctpHeader) && has(ipv4)",
};
static const char *const kPatterns[] = {
    "*", "fuzz", "AODV*", "aodv::Rreq or GPSRBeacon", "app*", "ping* or arp*",
};
static std::vector<PacketFilter *> g_filters;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    for (const char *e : kExpressions) {
        auto f = new PacketFilter();
        f->setExpression(e);
        g_filters.push_back(f);
    }
    for (const char *p : kPatterns) {
        auto f = new PacketFilter();
        f->setPattern(p);
        g_filters.push_back(f);
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return -1;
    const PacketFilter *filter = g_filters[data[0] % g_filters.size()];
    Packet *packet = new Packet("fuzz", makeShared<BytesChunk>(data + 1, size - 1));
    packet->addTag<PacketProtocolTag>()->setProtocol(&Protocol::ethernetMac);
    try {
        (void)filter->matches(packet);
    }
    catch (const std::exception&) {
    }
    delete packet;
    return 0;
}
