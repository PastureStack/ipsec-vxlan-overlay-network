# syntax=docker/dockerfile:1.7
FROM ghcr.io/pasturestack/ubuntu-security-backports:v0.1.1@sha256:45d6b507b63a18459ae5cf76afd4d9731f8ef43b9c40e4c3dbb01899e1752b19 AS ubuntu_security_backports
FROM ubuntu:26.04@sha256:2260313b31c8c011cd2eebe728008efac1b3982be73eb71348ea2648d2c0e09b AS qualified_backports

COPY ubuntu-apt.lock /licenses/ubuntu-apt.lock
COPY security/install-ubuntu-security-updates.sh /usr/local/lib/pasturestack/install-ubuntu-security-updates.sh
COPY security/ubuntu-security-packages.lock /usr/share/pasturestack/ubuntu-security-packages.lock
COPY security/ubuntu-20261128-security.lock /usr/share/pasturestack/ubuntu-20261128-security.lock

ADD --checksum=sha256:a7e3bf769aec16ba21ca39cba180d6d311dafcbae68346a05f137c5cc26c9ca6 https://security.ubuntu.com/ubuntu/pool/main/c/ca-certificates/ca-certificates_20260816ubuntu0.26.04.2_all.deb /tmp/ca-certificates.deb
ADD --checksum=sha256:0de729b8fe0e1c67c04e8e8d5bd6e0420dbd47f75b93f0b71c8e740edc2d5ffc \
    https://security.ubuntu.com/ubuntu/pool/main/a/apt/apt_3.2.1ubuntu0.1_amd64.deb \
    /tmp/apt.deb
ADD --checksum=sha256:94e5d41303265b66af0f8c70ade18bfb77260ad286edee6c8045faddef82b94c \
    https://security.ubuntu.com/ubuntu/pool/main/a/apt/libapt-pkg7.0_3.2.1ubuntu0.1_amd64.deb \
    /tmp/libapt-pkg7.0.deb
ADD --checksum=sha256:44742b1e9c947ebb3b82215c13d968bd54e2e60bc42244af69301c5d057bb340 https://snapshot.ubuntu.com/ubuntu/20260930T000000Z/pool/main/o/openssl/libssl3t64_3.5.5-1ubuntu3.6_amd64.deb /tmp/pasturestack-libssl3t64.deb
ADD --checksum=sha256:588e7f17afb9263a348c9587330805fc856536402328bec1660ff3a95e61bb4c https://snapshot.ubuntu.com/ubuntu/20260930T000000Z/pool/main/o/openssl/openssl_3.5.5-1ubuntu3.6_amd64.deb /tmp/pasturestack-openssl.deb
ADD --checksum=sha256:1b582b937a1f7a8f987da9e1bbfcc806faea714267631ce0fbbd352c924b7daf https://snapshot.ubuntu.com/ubuntu/20260930T000000Z/pool/main/o/openssl/openssl-provider-legacy_3.5.5-1ubuntu3.6_amd64.deb /tmp/pasturestack-openssl-provider-legacy.deb
ADD --checksum=sha256:79576bb61b9a406cea9eb73d0c565cc6254a6b6d2e7198f44758d2d7c61a7aec https://snapshot.ubuntu.com/ubuntu/20261023T000000Z/pool/main/s/strongswan/strongswan_6.0.4.orig.tar.bz2 /licenses/strongswan-source/strongswan_6.0.4.orig.tar.bz2
ADD --checksum=sha256:1f6cfddbefa64298e0cd7dbfcf8dde7eb0b81f708a70f180698a9addbc77e631 https://snapshot.ubuntu.com/ubuntu/20261023T000000Z/pool/main/s/strongswan/strongswan_6.0.4-1ubuntu3.2.debian.tar.xz /licenses/strongswan-source/strongswan_6.0.4-1ubuntu3.2.debian.tar.xz
ADD --checksum=sha256:ee6958695eaf9f486e7c5eabb90232ed15bf54df054c82d2836ed00f71d82d94 https://snapshot.ubuntu.com/ubuntu/20261023T000000Z/pool/main/s/strongswan/strongswan_6.0.4-1ubuntu3.2.dsc /licenses/strongswan-source/strongswan_6.0.4-1ubuntu3.2.dsc

ARG IMAGE_VERSION=dev
ARG IMAGE_REVISION=unknown
ARG CNI_VERSION=v0.3.0
ARG CNI_SHA256=b1ae09833a238c51161918a8849031efdb46cf0068ea5b752e362d9836e2af7d
ARG CNI_BRIDGE_VERSION=v0.7.2
ARG CNI_BRIDGE_SHA256=e9050b13aaa769a7a22b287c76d5dbac80cbee390f4c0b0b6db23a73f90cee59
ARG WEAVE_ROUTER_VERSION=r-v0.0.4
ARG WEAVE_ROUTER_SHA256=15d55366dbcc33c8a9fd3ca5d3e53256b9184966bc1a59e2c88ed524660382ea

RUN set -eux; \
    . /licenses/ubuntu-apt.lock; \
    rm -f /usr/bin/pebble; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; \
    rm -rf /tmp/ca-bootstrap; \
    mkdir -p /tmp/ca-bootstrap /etc/ssl/certs; \
    dpkg-deb --extract /tmp/ca-certificates.deb /tmp/ca-bootstrap; \
    find /tmp/ca-bootstrap/usr/share/ca-certificates -type f -name '*.crt' \
        | LC_ALL=C sort \
        | while IFS= read -r certificate; do sed -e '$a\' "${certificate}"; done \
        > /etc/ssl/certs/ca-certificates.crt; \
    test -s /etc/ssl/certs/ca-certificates.crt; \
    printf 'Types: deb deb-src\nURIs: https://snapshot.ubuntu.com/ubuntu/%s\nSuites: resolute resolute-updates resolute-backports resolute-security\nComponents: main universe restricted multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\nSnapshot: no\n' \
        "${UBUNTU_APT_SNAPSHOT}" > /etc/apt/sources.list.d/pasturestack-snapshot.sources; \
    printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\nAcquire::https::Timeout "30";\nAcquire::http::Pipeline-Depth "0";\nAcquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";\nAcquire::https::Verify-Peer "true";\nAcquire::https::Verify-Host "true";\nAcquire::AllowInsecureRepositories "false";\nAPT::Get::AllowUnauthenticated "false";\n' > /etc/apt/apt.conf.d/80pasturestack-retries; \
    dpkg -i /tmp/apt.deb /tmp/libapt-pkg7.0.deb; \
    for package in apt libapt-pkg7.0; do \
        test "$(dpkg-query -W -f='${Version}' "$package")" = '3.2.1ubuntu0.1'; \
    done; \
    rm -f /tmp/apt.deb /tmp/libapt-pkg7.0.deb; \
    apt-get update --error-on=any; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        arptables="${UBUNTU_APT_ARPTABLES_VERSION}" \
        bash="${UBUNTU_APT_BASH_VERSION}" \
        bridge-utils="${UBUNTU_APT_BRIDGE_UTILS_VERSION}" \
        /tmp/ca-certificates.deb \
        conntrack="${UBUNTU_APT_CONNTRACK_VERSION}" \
        curl="${UBUNTU_APT_CURL_VERSION}" \
        ethtool="${UBUNTU_APT_ETHTOOL_VERSION}" \
        iproute2="${UBUNTU_APT_IPROUTE2_VERSION}" \
        ipset="${UBUNTU_APT_IPSET_VERSION}" \
        iptables="${UBUNTU_APT_IPTABLES_VERSION}" \
        iputils-ping="${UBUNTU_APT_IPUTILS_PING_VERSION}" \
        kmod="${UBUNTU_APT_KMOD_VERSION}" \
        nftables="${UBUNTU_APT_NFTABLES_VERSION}" \
        libstrongswan-extra-plugins="${UBUNTU_APT_STRONGSWAN_VERSION}" \
        libstrongswan-standard-plugins="${UBUNTU_APT_STRONGSWAN_VERSION}" \
        /tmp/pasturestack-libssl3t64.deb \
        /tmp/pasturestack-openssl.deb \
        /tmp/pasturestack-openssl-provider-legacy.deb \
        psmisc="${UBUNTU_APT_PSMISC_VERSION}" \
        strongswan-charon="${UBUNTU_APT_STRONGSWAN_VERSION}" \
        strongswan-swanctl="${UBUNTU_APT_STRONGSWAN_VERSION}" \
        tar="${UBUNTU_APT_TAR_VERSION}" \
        util-linux="${UBUNTU_APT_UTIL_LINUX_VERSION}"; \
    test "$(dpkg-query -W -f='${Version}' ca-certificates)" = "${UBUNTU_APT_CA_CERTIFICATES_VERSION}"; \
    for package in openssl libssl3t64 openssl-provider-legacy; do \
        test "$(dpkg-query -W -f='${Version}' "$package")" = "${UBUNTU_APT_OPENSSL_VERSION}"; \
    done; \
    sh /usr/local/lib/pasturestack/install-ubuntu-security-updates.sh /usr/share/pasturestack/ubuntu-security-packages.lock /etc/ssl/certs/ca-certificates.crt; \
    UBUNTU_SECURITY_ARCHIVE=https://archive.ubuntu.com/ubuntu sh /usr/local/lib/pasturestack/install-ubuntu-security-updates.sh /usr/share/pasturestack/ubuntu-20261128-security.lock /etc/ssl/certs/ca-certificates.crt; \
    printf '%s\n' libperl5.40=5.40.1-7ubuntu0.4 perl=5.40.1-7ubuntu0.4 perl-base=5.40.1-7ubuntu0.4 perl-modules-5.40=5.40.1-7ubuntu0.4 > /tmp/ubuntu-perl-security.lock; \
    UBUNTU_SECURITY_ARCHIVE=https://archive.ubuntu.com/ubuntu sh /usr/local/lib/pasturestack/install-ubuntu-security-updates.sh /tmp/ubuntu-perl-security.lock /etc/ssl/certs/ca-certificates.crt; \
    rm -f /tmp/ubuntu-perl-security.lock; \
    for package in libstrongswan libstrongswan-extra-plugins libstrongswan-standard-plugins strongswan-charon strongswan-libcharon strongswan-swanctl; do \
        test "$(dpkg-query -W -f='${Version}' "$package")" = "${UBUNTU_APT_STRONGSWAN_SECURITY_VERSION}"; \
    done; \
    test "$(dpkg-query -W -f='${Version}' systemd-standalone-sysusers)" = '259.5-0ubuntu3.4'; \
    mkdir -p /licenses/ubuntu-packages; \
    for package in strongswan-charon strongswan-swanctl libstrongswan-standard-plugins libstrongswan-extra-plugins; do \
        cp "/usr/share/doc/${package}/copyright" "/licenses/ubuntu-packages/${package}-copyright"; \
    done; \
    apt-cache showsrc strongswan | grep -Fx "Version: ${UBUNTU_APT_STRONGSWAN_VERSION}"; \
    dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort > /usr/share/pasturestack/ubuntu-security-packages.tsv; \
    { printf 'snapshot\t%s\n' "${UBUNTU_APT_SNAPSHOT}"; dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort; } \
        > /licenses/IPSEC-VXLAN-OVERLAY-RUNTIME-UBUNTU-APT-PACKAGES.tsv; \
    rm -rf /var/lib/apt/lists/* /tmp/ca-certificates.deb /tmp/ca-bootstrap \
        /tmp/pasturestack-libssl3t64.deb /tmp/pasturestack-openssl.deb /tmp/pasturestack-openssl-provider-legacy.deb

RUN set -eux; \
    fetch() { \
        url="$1"; destination="$2"; expected="$3"; \
        curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$destination" "$url"; \
        echo "$expected  $destination" | sha256sum -c -; \
    }; \
    fetch \
        "https://github.com/rancher/weave/releases/download/${WEAVE_ROUTER_VERSION}/r" \
        /usr/bin/weave-router \
        "${WEAVE_ROUTER_SHA256}"; \
    fetch \
        "https://github.com/containernetworking/cni/releases/download/${CNI_VERSION}/cni-${CNI_VERSION}.tgz" \
        /tmp/cni.tgz \
        "${CNI_SHA256}"; \
    fetch \
        "https://github.com/rancher/rancher-cni-bridge/releases/download/${CNI_BRIDGE_VERSION}/rancher-cni-bridge-${CNI_BRIDGE_VERSION}.tar.gz" \
        /tmp/cni-bridge.tgz \
        "${CNI_BRIDGE_SHA256}"; \
    mkdir -p /opt/cni/bin /tmp/cni /tmp/cni-bridge; \
    tar -xzf /tmp/cni.tgz -C /tmp/cni ./loopback; \
    tar -xzf /tmp/cni-bridge.tgz -C /tmp/cni-bridge; \
    install -m 0755 /tmp/cni/loopback /opt/cni/bin/loopback; \
    install -m 0755 /tmp/cni-bridge/rancher-bridge /opt/cni/bin/pasture-bridge-core; \
    chmod 0755 /usr/bin/weave-router; \
    rm -rf /tmp/cni.tgz /tmp/cni-bridge.tgz /tmp/cni /tmp/cni-bridge

COPY ipsec-vxlan-overlay-network ipsec-vxlan-overlay-topology per-host-subnet mount-propagation /usr/bin/
COPY metadata-cni-ipam host-local-cni-ipam flat-cni-ipam /opt/cni/bin/
COPY pasture-cni-resolver /opt/cni/bin/pasture-bridge
COPY start.sh start-ipsec.sh start-vxlan.sh start-flat.sh start-cni-driver.sh firewall-backend.sh wait-for-overlay-port.sh update-platform-ca /usr/bin/
COPY pasturestack-entrypoint.sh /pasturestack-entrypoint.sh
COPY strongswan-pasturestack.conf /etc/strongswan.d/pasturestack-overlay.conf
COPY licenses/source /licenses/pasturestack
COPY licenses/vendor /licenses/pasturestack/vendor

RUN set -eux; \
    mkdir -p /etc/cni/net.d /etc/ipsec /var/lib/cattle /var/lib/pasturestack /var/lib/rancher /var/log /var/run; \
    chmod 0755 \
        /pasturestack-entrypoint.sh \
        /usr/bin/ipsec-vxlan-overlay-network \
        /usr/bin/ipsec-vxlan-overlay-topology \
        /usr/bin/per-host-subnet \
        /usr/bin/mount-propagation \
        /usr/bin/start.sh \
        /usr/bin/start-ipsec.sh \
        /usr/bin/start-vxlan.sh \
        /usr/bin/start-flat.sh \
        /usr/bin/start-cni-driver.sh \
        /usr/bin/firewall-backend.sh \
        /usr/bin/wait-for-overlay-port.sh \
        /usr/bin/update-platform-ca \
        /opt/cni/bin/metadata-cni-ipam \
        /opt/cni/bin/pasture-bridge \
        /opt/cni/bin/pasture-bridge-core \
        /opt/cni/bin/host-local-cni-ipam \
        /opt/cni/bin/flat-cni-ipam; \
    ln -s /usr/lib/ipsec/charon /usr/bin/charon; \
    ln -s ipsec-vxlan-overlay-network /usr/bin/ipsec-vxlan-connectivity-check; \
    ln -s ipsec-vxlan-overlay-network /usr/bin/connectivity-check; \
    ln -s ipsec-vxlan-overlay-network /usr/bin/rancher-net; \
    ln -s mount-propagation /usr/bin/share-mnt; \
    ln -s weave-router /usr/bin/r; \
    ln -s pasture-bridge /opt/cni/bin/rancher-bridge; \
    ln -s metadata-cni-ipam /opt/cni/bin/rancher-cni-ipam; \
    ln -s host-local-cni-ipam /opt/cni/bin/rancher-host-local-ipam; \
    ln -s flat-cni-ipam /opt/cni/bin/rancher-flat-ipam

LABEL org.opencontainers.image.source="https://github.com/PastureStack/ipsec-vxlan-overlay-network" \
      org.opencontainers.image.description="PastureStack IPsec and VXLAN overlay network runtime." \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.pasturestack.third-party-licenses="See /licenses/pasturestack/THIRD_PARTY_NOTICES.md"

# Install only qualified packages already present after the final Ubuntu update.
# This read-only build mount leaves no installer, archive or extra runtime tool.
RUN --mount=from=ubuntu_security_backports,source=/out,target=/opt/pasturestack/ubuntu-security-backports,ro \
    set -eux; \
    evidence=/usr/share/pasturestack/security/ubuntu-backports; \
    mkdir -p "${evidence}"; \
    /opt/pasturestack/ubuntu-security-backports/install-existing-backports --install-in-docker-build > "${evidence}/install.json"; \
    /opt/pasturestack/ubuntu-security-backports/install-existing-backports --verify-installed > "${evidence}/verify.json"; \
    for document in manifest.json qualification.json openvex.json source-inputs.lock.json; do \
        cp "/opt/pasturestack/ubuntu-security-backports/${document}" "${evidence}/${document}"; \
    done; \
    printf '%s\n' 'ghcr.io/pasturestack/ubuntu-security-backports:v0.1.1@sha256:45d6b507b63a18459ae5cf76afd4d9731f8ef43b9c40e4c3dbb01899e1752b19' > "${evidence}/bundle-image.txt"; \
    (cd "${evidence}" && sha256sum manifest.json qualification.json openvex.json source-inputs.lock.json install.json verify.json bundle-image.txt > SHA256SUMS); \
    dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort > /usr/share/pasturestack/ubuntu-security-packages.tsv; \
    . /licenses/ubuntu-apt.lock; \
    { printf 'snapshot\t%s\n' "${UBUNTU_APT_SNAPSHOT}"; dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort; } \
        > /licenses/IPSEC-VXLAN-OVERLAY-RUNTIME-UBUNTU-APT-PACKAGES.tsv; \
    rm -f /var/cache/ldconfig/aux-cache

FROM scratch AS official_ubuntu_security
ADD --checksum=sha256:be83aefc14597fba683031a520f303950a7338b95d74decbe625faa51c49933e https://security.ubuntu.com/ubuntu/pool/main/g/glibc/libc6_2.43-2ubuntu2.7_amd64.deb /tmp/official-ubuntu-security/libc6.deb
ADD --checksum=sha256:c0393ea4fa3c45cefe0351db369d3a4a459edc8045856f2e3612ca17e77b2797 https://security.ubuntu.com/ubuntu/pool/main/g/glibc/libc-bin_2.43-2ubuntu2.7_amd64.deb /tmp/official-ubuntu-security/libc-bin.deb
ADD --checksum=sha256:408ba056d39651c2489b59522a614276d7a96020c6a401e73cd0da7d771764b0 https://security.ubuntu.com/ubuntu/pool/main/g/glibc/libc-gconv-modules-extra_2.43-2ubuntu2.7_amd64.deb /tmp/official-ubuntu-security/libc-gconv-modules-extra.deb
# Ubuntu 26.04 resolute-security snapshot, USN-8956-1.
ADD --checksum=sha256:bedeef1cf3268f90338c411cdb0a45b224d0660fd2240f310f380316c8244606 https://snapshot.ubuntu.com/ubuntu/20261107T200000Z/pool/main/b/brotli/libbrotli1_1.2.0-3ubuntu0.1_amd64.deb /tmp/official-ubuntu-security/libbrotli1.deb

FROM qualified_backports AS runtime
RUN --mount=from=official_ubuntu_security,source=/tmp/official-ubuntu-security,target=/tmp/official-ubuntu-security,ro \
    set -eux; \
    set -- \
        'libc6 glibc 2.43-2ubuntu2.7' 'libc-bin glibc 2.43-2ubuntu2.7' \
        'libc-gconv-modules-extra glibc 2.43-2ubuntu2.7' \
        'libbrotli1 brotli 1.2.0-3ubuntu0.1'; \
    for spec in "$@"; do \
        package="${spec%% *}"; \
        source_and_version="${spec#* }"; \
        source="${source_and_version%% *}"; \
        version="${source_and_version#* }"; \
        archive="/tmp/official-ubuntu-security/$package.deb"; \
        test "$(dpkg-deb -f "$archive" Package)" = "$package"; \
        test "$(dpkg-deb -f "$archive" Source)" = "$source"; \
        test "$(dpkg-deb -f "$archive" Architecture)" = amd64; \
        test "$(dpkg-deb -f "$archive" Version)" = "$version"; \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" lt "$version"; \
    done; \
    dpkg --path-include='/usr/share/doc/libc6/*' --path-include='/usr/share/man/man1/getconf.1.gz' \
        --path-include='/usr/share/man/man1/tzselect.1.gz' --path-include='/usr/share/doc/libbrotli1/*' \
        --install /tmp/official-ubuntu-security/*.deb; \
    audit="$(dpkg --audit)"; \
    test -z "$audit"; \
    for spec in "$@"; do \
        package="${spec%% *}"; \
        version="${spec##* }"; \
        test "$(dpkg-query -W -f='${Version}' "$package")" = "$version"; \
        integrity="$(dpkg --verify "$package")"; \
        test -z "$integrity"; \
    done; \
    getent hosts localhost >/dev/null; \
    curl --version | grep -F 'brotli/'; \
    printf '%s\n' 'PastureStack' | grep -Pqx 'Pasture(?:Stack)'; \
    rm -f /var/cache/ldconfig/aux-cache /var/log/dpkg.log; \
    dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort > /usr/share/pasturestack/ubuntu-security-packages.tsv

RUN set -eu; \
    . /licenses/ubuntu-apt.lock; \
    { printf 'snapshot\t%s\n' "${UBUNTU_APT_SNAPSHOT}"; dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort; } \
        > /licenses/IPSEC-VXLAN-OVERLAY-RUNTIME-UBUNTU-APT-PACKAGES.tsv

ENTRYPOINT ["/pasturestack-entrypoint.sh"]
CMD ["start.sh"]
