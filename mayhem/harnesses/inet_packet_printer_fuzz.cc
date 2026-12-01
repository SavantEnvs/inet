// libFuzzer harness: INET's PacketPrinter (the cMessagePrinter Qtenv and the event log use for
// every packet) over a packet built from raw frame bytes. It dissects the packet from the
// protocol in its PacketProtocolTag and runs the per-protocol ProtocolPrinters over the PDU tree.
//
// Input: the first byte selects the start protocol (the tag a network interface puts on a
// received frame); the rest is the frame. Printing is done with the default options and once
// with the format directives, writing to a string.
// Kept across inputs: only the simulation context (inet_sim_env.h).
#include <cstdint>
#include <cstddef>
#include <exception>
#include <sstream>

#include "inet_sim_env.h"

#include "inet/common/Protocol.h"
#include "inet/common/ProtocolTag_m.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/common/packet/printer/PacketPrinter.h"

using namespace inet;

static const Protocol *const kStartProtocols[] = {
    &Protocol::ethernetMac, &Protocol::ieee80211Mac, &Protocol::ipv4, &Protocol::ipv6, &Protocol::ppp,
    &Protocol::ieee80211Radiotap, &Protocol::ieee802154, &Protocol::ethernetPhy, &Protocol::ieee80211Mgmt,
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return -1;
    const Protocol *protocol = kStartProtocols[data[0] % (sizeof(kStartProtocols) / sizeof(kStartProtocols[0]))];
    Packet *packet = new Packet("fuzz", makeShared<BytesChunk>(data + 1, size - 1));
    packet->addTag<PacketProtocolTag>()->setProtocol(protocol);
    try {
        PacketPrinter printer;
        std::ostringstream s;
        printer.printMessage(s, packet);
        (void)printer.printPacketToString(packet, "%i %s %d %p %l %t");
    }
    catch (const std::exception&) {
    }
    delete packet;
    return 0;
}
