FROM rockylinux:9 AS builder

RUN dnf install -y dnf-plugins-core \
    && dnf config-manager --set-enabled crb \
    && dnf install -y \
    clang \
    llvm \
    gcc \
    gcc-c++ \
    make \
    binutils \
    bpftool \
    elfutils-libelf-devel \
    libbpf-devel \
    zlib-devel \
    python3 \
    && dnf clean all

WORKDIR /src
COPY Makefile pyproject.toml install.sh LICENSE ./
COPY bin/ ./bin/
COPY kray/ ./kray/
COPY progs/ ./progs/
COPY daemon/ ./daemon/
COPY tests/native/ ./tests/native/

RUN ./install.sh --prefix /opt/kray --no-daemon

FROM rockylinux:9 AS runtime

RUN dnf install -y python3 graphviz iproute binutils \
    && dnf clean all \
    && useradd --system --uid 10001 --create-home --shell /sbin/nologin kray

COPY --from=builder /opt/kray /usr/local

WORKDIR /home/kray
USER kray

EXPOSE 8080 8090

ENTRYPOINT ["kray"]
CMD ["doctor"]
