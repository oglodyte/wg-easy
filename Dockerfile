ARG NODE_IMAGE=docker.io/library/node:24.22.1-alpine3.23@sha256:0468540aa58203ff9e40c2aab3907c52644ab818af6176b1c70a026137dc92a2
FROM ${NODE_IMAGE} AS build
WORKDIR /app

ARG PNPM_VERSION=12.14.0

# Install the repository-declared package manager without a moving Corepack update.
RUN corepack enable pnpm && corepack prepare "pnpm@${PNPM_VERSION}" --activate

# Copy Web UI
COPY src/package.json src/pnpm-lock.yaml src/pnpm-workspace.yaml ./
# The full source tree is intentionally copied after this cacheable dependency
# layer. Defer Nuxt's postinstall preparation until then; on arm64 it must not
# run against this incomplete source tree.
RUN pnpm install --frozen-lockfile --ignore-scripts

# Build UI
COPY src ./
RUN pnpm exec nuxt prepare && pnpm build && \
    pnpm exec esbuild native/regional-observer.ts --bundle --platform=node --format=cjs --outfile=.output/server/regional-observer.cjs

# The pinned AWG tools are independent of changes to the application.
FROM ${NODE_IMAGE} AS awg-build
WORKDIR /app
ARG AMNEZIAWG_GO_VERSION=v3.1.20260828
ARG AMNEZIAWG_GO_COMMIT=b5928efb6ca19f0153958460c3d141f04abc5c2e
ARG AMNEZIAWG_TOOLS_VERSION=v3.1.20260812
ARG AMNEZIAWG_TOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
COPY src/native/network-namespace-cookie.c native/network-namespace-cookie.c
COPY scripts/awg-syncconf-delta.patch /tmp/awg-syncconf-delta.patch
COPY staging/phase0/client-lab/patch-awg-quick.sh /tmp/patch-awg-quick.sh
RUN apk add linux-headers build-base go git && \
    cc -std=c11 -Wall -Wextra -Werror -O2 native/network-namespace-cookie.c -o /app/wg-easy-netns-cookie && \
    git clone --depth 1 --branch "${AMNEZIAWG_TOOLS_VERSION}" https://github.com/amnezia-vpn/amneziawg-tools.git && \
    git clone --depth 1 --branch "${AMNEZIAWG_GO_VERSION}" https://github.com/amnezia-vpn/amneziawg-go && \
    test "$(git -C amneziawg-tools rev-parse HEAD)" = "${AMNEZIAWG_TOOLS_COMMIT}" && \
    test "$(git -C amneziawg-go rev-parse HEAD)" = "${AMNEZIAWG_GO_COMMIT}" && \
    sh /tmp/patch-awg-quick.sh amneziawg-tools/src/wg-quick/linux.bash && \
    cd amneziawg-go && \
    make && \
    cd ../amneziawg-tools/src && \
    patch -p1 < /tmp/awg-syncconf-delta.patch && \
    make && \
    sed -i 's|\[\[ $proto == -4 \]\] && cmd sysctl -q net\.ipv4\.conf\.all\.src_valid_mark=1|[[ $proto == -4 ]] \&\& [[ $(sysctl -n net.ipv4.conf.all.src_valid_mark) != 1 ]] \&\& cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1|' ./wg-quick/linux.bash

COPY src/native/regional-observe.c native/regional-observe.c
RUN cc -std=c11 -Wall -Wextra -Werror -O2 native/regional-observe.c -o /app/wg-easy-regional-observe

# Copy build result to a new image.
# This saves a lot of disk space.
FROM ${NODE_IMAGE}
WORKDIR /app

HEALTHCHECK --interval=1m --timeout=5s --retries=3 CMD /usr/bin/timeout 5s /usr/bin/wget -q -O /dev/null http://127.0.0.1:51821/api/health

# Copy build
COPY --from=build /app/.output /app
# Copy migrations
COPY --from=build /app/server/database/migrations /app/server/database/migrations
# cli
COPY --from=build /app/cli/cli.sh /usr/local/bin/cli
RUN chmod +x /usr/local/bin/cli
# Copy amneziawg-go
COPY --from=awg-build /app/amneziawg-go/amneziawg-go /usr/bin/amneziawg-go
COPY --from=awg-build /app/wg-easy-regional-observe /usr/local/bin/wg-easy-regional-observe
COPY --from=awg-build /app/wg-easy-netns-cookie /usr/local/bin/wg-easy-netns-cookie
RUN chmod +x /usr/bin/amneziawg-go
# Copy amneziawg-tools
COPY --from=awg-build /app/amneziawg-tools/src/wg /usr/bin/awg
COPY --from=awg-build /app/amneziawg-tools/src/wg-quick/linux.bash /usr/bin/awg-quick
RUN chmod +x /usr/bin/awg /usr/bin/awg-quick

# Install Linux packages
RUN apk add --no-cache \
    dpkg \
    dumb-init \
    iptables \
    ip6tables \
    iproute2 \
    nftables \
    conntrack-tools \
    kmod \
    iptables-legacy \
    wireguard-go \
    wireguard-tools

RUN mkdir -p /etc/amnezia
RUN ln -s /etc/wireguard /etc/amnezia/amneziawg

# Use iptables-legacy
RUN update-alternatives --install /usr/sbin/iptables iptables /usr/sbin/iptables-legacy 10 --slave /usr/sbin/iptables-restore iptables-restore /usr/sbin/iptables-legacy-restore --slave /usr/sbin/iptables-save iptables-save /usr/sbin/iptables-legacy-save
RUN update-alternatives --install /usr/sbin/ip6tables ip6tables /usr/sbin/ip6tables-legacy 10 --slave /usr/sbin/ip6tables-restore ip6tables-restore /usr/sbin/ip6tables-legacy-restore --slave /usr/sbin/ip6tables-save ip6tables-save /usr/sbin/ip6tables-legacy-save

# Set Environment
ENV DEBUG=Server,WireGuard,Database,CMD,Firewall
ENV PORT=51821
ENV HOST=0.0.0.0
ENV INSECURE=false
ENV INIT_ENABLED=false
ENV DISABLE_IPV6=false

LABEL org.opencontainers.image.source=https://github.com/wg-easy/wg-easy
LABEL org.opencontainers.image.node.version="24.22.1"
LABEL org.opencontainers.image.amneziawg-go.revision="b5928efb6ca19f0153958460c3d141f04abc5c2e"
LABEL org.opencontainers.image.amneziawg-tools.revision="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"

# Run Web UI
CMD ["/usr/bin/dumb-init", "node", "server/index.mjs"]
