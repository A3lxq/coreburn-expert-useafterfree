FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        python3 \
        sudo \
        findutils \
    && rm -rf /var/lib/apt/lists/*

COPY docker/coreburnd.c /opt/coreburnd.c
# Expert tier: NX + canary + PIE + partial RELRO. All four are
# ELF/stack-level protections; this bug lives on the heap in a
# dangling pointer, so none of them touch it.
RUN gcc -O0 -fstack-protector-all -pie -fPIE -Wl,-z,relro \
        -o /opt/coreburnd /opt/coreburnd.c -lssl -lcrypto \
    && rm /opt/coreburnd.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7606 7706

ENTRYPOINT ["/opt/entrypoint.sh"]
