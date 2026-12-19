FROM rockylinux:9

RUN dnf install -y \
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
    graphviz \
    iproute \
    && dnf clean all

WORKDIR /workspace
COPY . /workspace

RUN ./install.sh --system --no-daemon

EXPOSE 8080 8090

ENTRYPOINT ["kray"]
CMD ["doctor"]
