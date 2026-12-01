# syntax=docker/dockerfile:1.7
#
# Commit image for INET (inet-framework/inet): the OMNeT++ network-protocol model library.
# INET builds on top of the OMNeT++ simulation kernel (>= 6.4), which apt does not ship, so it is
# built once here from the pinned release tarball into /opt/toolchains/deps/omnetpp-6.5.0
# (uninstrumented, static libs, DWARF 3 — SPEC §6.2 item 19). mayhem/build.sh then builds INET
# itself with the sanitizer flags and links the fuzz harnesses against it.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# OMNeT++'s build tools: opp_featuretool / opp_makemake need python3; the kernel's NED/msg parsers
# need bison/flex (in the base); libxml2 for the XML config reader.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        python3 libxml2-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

ARG OMNETPP_VER=6.5.0
ARG OMNETPP_SHA256=2e7dcea63abe235716e3a63ffce17a294775e99a8bd313172c367b932f18972f
RUN d=/opt/toolchains/deps/omnetpp-${OMNETPP_VER} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/omnetpp.tgz \
      https://github.com/omnetpp/omnetpp/releases/download/omnetpp-${OMNETPP_VER}/omnetpp-${OMNETPP_VER}-core.tgz \
 && echo "${OMNETPP_SHA256}  /tmp/omnetpp.tgz" | sha256sum -c - \
 && tar -xzf /tmp/omnetpp.tgz --strip-components=1 -C "$d/src" && rm -f /tmp/omnetpp.tgz \
 && cd "$d/src" && cp configure.user.dist configure.user \
 && export __omnetpp_root_dir="$d/src" PATH="$d/src/bin:$PATH" PYTHONPATH="$d/src/python" \
 && env -u SOURCE_DATE_EPOCH ./configure WITH_QTENV=no WITH_OSG=no WITH_OSGEARTH=no WITH_PYTHON=no WITH_SCAVE_PYTHON_BINDINGS=no WITH_TKENV=no USE_CCACHE_PREFIX=no WITH_BACKTRACE=no \
        WITH_LIBXML=yes WITH_PARSIM=no SHARED_LIBS=no PREFER_LLD=no \
        CFLAGS_RELEASE="-O2 -g -gdwarf-3 -DNDEBUG=1" \
 && make MODE=release -j"$(nproc)" base \
 && ln -s src/include "$d/include" && ln -s src/lib "$d/lib" && ln -s src/bin "$d/bin" \
 && find "$d/src" -name '*.o' -delete && chmod -R a+rX,go-w "$d"
ENV OMNETPP_ROOT=/opt/toolchains/deps/omnetpp-6.5.0/src
ENV PATH=/opt/toolchains/deps/omnetpp-6.5.0/src/bin:$PATH

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
