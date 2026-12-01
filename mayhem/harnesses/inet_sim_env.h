// Minimal in-process OMNeT++ simulation context for the INET fuzz harnesses, set up once.
// Mirrors omnetpp/samples/embedding/main.cc: run the static code fragments (which register
// INET's protocols, serializers and dissectors), then install a cSimulation with a null
// environment as the active simulation. No network is set up: the harnesses only use the
// packet API (Packet, PacketDissector, PcapReader), which needs an active simulation for
// object ownership but no modules.
// Kept across inputs on purpose: the simulation object and the (read-only after setup)
// protocol/serializer/dissector registries.
#pragma once

#include <omnetpp.h>
#include "inet/common/INETDefs.h"
#include <cstdio>
#include <cstdlib>

namespace inet_fuzz {

using namespace omnetpp;

class EmptyConfig : public cConfiguration
{
  protected:
    class NullKeyValue : public KeyValue {
      public:
        virtual const char *getKey() const override { return nullptr; }
        virtual const char *getValue() const override { return nullptr; }
        virtual const char *getBaseDirectory() const override { return nullptr; }
    };
    NullKeyValue nullKeyValue;
    virtual const char *substituteVariables(const char *value) const override { return value; }

  public:
    virtual const char *getConfigValue(const char *key) const override { return nullptr; }
    virtual const KeyValue& getConfigEntry(const char *key) const override { return nullKeyValue; }
    virtual const char *getPerObjectConfigValue(const char *objectFullPath, const char *keySuffix) const override { return nullptr; }
    virtual const KeyValue& getPerObjectConfigEntry(const char *objectFullPath, const char *keySuffix) const override { return nullKeyValue; }
};

class MinimalEnv : public cNullEnvir
{
  public:
    bool echo = false;
    MinimalEnv(int ac, char **av, cConfiguration *c) : cNullEnvir(ac, av, c) {}
    virtual void readParameter(cPar *par) override {
        if (par->containsValue())
            par->acceptDefault();
        else
            throw cRuntimeError("no value for parameter %s", par->getFullPath().c_str());
    }
    virtual void sputn(const char *s, int n) {
        if (echo)
            (void)::fwrite(s, 1, n, stdout);
    }
};

inline MinimalEnv *setUpSimulation(bool echoLog)
{
    // OMNeT++'s StartupChecker (src/sim/onstartup.cc) puts __OPPSIM_LOADED__=yes into the
    // environment at static-init time and exit(1)s when it finds it already set, to catch a
    // second copy of oppsim in one process. Child processes inherit it, so every process the
    // fuzzer spawns from this one (libFuzzer -fork/-jobs workers, which Mayhem uses) died at
    // start-up before running a single input. This process is already past that check; clear
    // the variable so its children start like a fresh process.
    ::unsetenv("__OPPSIM_LOADED__");
    static cStaticFlag staticFlag;
    CodeFragments::executeAll(CodeFragments::STARTUP);
    SimTime::setScaleExp(-12);
    static char arg0[] = "inet_fuzz";
    static char *argv[] = { arg0, nullptr };
    auto env = new MinimalEnv(1, argv, new EmptyConfig());
    env->echo = echoLog;
    cSimulation *sim = new cSimulation("simulation", env);
    cSimulation::setActiveSimulation(sim);
    // INET registers its protocol dissectors and chunk serializers (Register_Protocol_Dissector,
    // Register_Serializer) as pre-network-setup code fragments into per-simulation shared data;
    // run them as setupNetwork() would.
#if OMNETPP_BUILDNUM < 2000
    inet::CodeFragment::executeAll(LF_PRE_NETWORK_SETUP);
#else
    sim->notifyLifecycleListeners(LF_PRE_NETWORK_SETUP);
#endif
    return env;
}

} // namespace inet_fuzz
