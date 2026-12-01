// libFuzzer harness: INET's standalone text-table file parsers.
//   mode 0: BonnMotionFileCache::getFile  (BonnMotion mobility traces, BonnMotionMobility)
//   mode 1-3: BerParseFile::parseFile + getPer  (802.11 BER tables read by
//            Ieee80211BerTableErrorModel), phy mode 'a', 'g' or 'b'
// Input: first byte selects the mode; the rest is the file content, written to a fresh mkstemp
// file under $TMPDIR (both parsers take a file name), parsed with a fresh parser object, then
// deleted. Parse errors are reported by cRuntimeError and rejected.
// Kept across inputs: only the simulation context (inet_sim_env.h).
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <unistd.h>

#include "inet_sim_env.h"

#include "inet/mobility/single/BonnMotionFileCache.h"
#include "inet/physicallayer/wireless/ieee80211/packetlevel/errormodel/BerParseFile.h"

using namespace inet;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    inet_fuzz::setUpSimulation(false);
    omnetpp::cLog::logLevel = omnetpp::LOGLEVEL_OFF;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    int mode = data[0] % 4;
    const char *tmpdir = getenv("TMPDIR");
    std::string path = std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/inet_text_XXXXXX";
    int fd = mkstemp(&path[0]);
    if (fd < 0)
        return 0;
    size_t off = 1;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0)
            break;
        off += n;
    }
    close(fd);
    try {
        if (mode == 0) {
            BonnMotionFileCache cache;
            const BonnMotionFile *file = cache.getFile(path.c_str());
            if (file != nullptr)
                for (int i = 0; i < 4; i++)
                    (void)file->getLine(i);
        }
        else {
            physicallayer::BerParseFile ber("agb"[mode - 1]);
            ber.parseFile(path.c_str());
            for (double speed : {1.0, 2.0, 6.0, 11.0, 24.0, 54.0})
                (void)ber.getPer(speed, 10.0, 1000);
        }
    }
    catch (const std::exception&) {
    }
    unlink(path.c_str());
    return 0;
}
