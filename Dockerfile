# syntax=docker/dockerfile:1

ARG PYTHON_IMAGE=python:3.14-slim-trixie
# Parallel C/C++ compile jobs. Each can use several hundred MB of RAM.
ARG BUILD_JOBS=1


FROM ghcr.io/astral-sh/uv:latest AS uv


# Python source
FROM ${PYTHON_IMAGE} AS builder

COPY --from=uv /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc libc6-dev \
        libgmp-dev libmpfr-dev libmpc-dev \
        libsasl2-dev libldap2-dev \
    && rm -rf /var/lib/apt/lists/*

ENV UV_PROJECT_ENVIRONMENT=/opt/venv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev


# Libcdoc
FROM ${PYTHON_IMAGE} AS cdoc

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git pkg-config \
        libxml2-dev zlib1g-dev libssl-dev \
        libflatbuffers-dev flatbuffers-compiler \
    && rm -rf /var/lib/apt/lists/*

ARG LIBCDOC_REF=master
ARG BUILD_JOBS
RUN git clone --depth=1 --branch "${LIBCDOC_REF}" https://github.com/open-eid/libcdoc.git /src

WORKDIR /src
RUN cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/cdoc \
    && cmake --build build --parallel "${BUILD_JOBS}" \
    && cmake --install build


# Libdigidocpp
FROM ${PYTHON_IMAGE} AS digidoc

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git pkg-config curl ca-certificates patch \
        libxml2-dev zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

ARG LIBDIGIDOCPP_REF=master
ARG XMLSEC_VERSION=1.3.12
ARG BUILD_JOBS
RUN git clone --depth=1 --branch "${LIBDIGIDOCPP_REF}" https://github.com/open-eid/libdigidocpp.git /src

WORKDIR /xmlsec
RUN curl -fsSL "https://github.com/lsh123/xmlsec/releases/download/${XMLSEC_VERSION}/xmlsec1-${XMLSEC_VERSION}.tar.gz" \
        | tar xz --strip-components=1 \
    && patch -Np1 -i "/src/xmlsec1-${XMLSEC_VERSION}.legacy.patch" \
    && ./configure --prefix=/opt/xmlsec1-static \
        --disable-dependency-tracking --disable-shared --with-pic \
        --disable-crypto-dl --disable-apps-crypto-dl \
        --without-gnutls --without-gcrypt --without-nss \
        --enable-openssl3-engines --without-libltdl --without-libxslt \
        --disable-apps --enable-static-linking \
    && make -j"${BUILD_JOBS}" && make install

WORKDIR /src
RUN PKG_CONFIG_PATH=/opt/xmlsec1-static/lib/pkgconfig \
    cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/digidoc \
        -DCMAKE_DISABLE_FIND_PACKAGE_SWIG=YES -DCMAKE_DISABLE_FIND_PACKAGE_Doxygen=YES \
        -DCMAKE_DISABLE_FIND_PACKAGE_Boost=YES -DBUILD_TESTING=OFF \
    && cmake --build build --parallel "${BUILD_JOBS}" \
    && cmake --install build


# Runtime stage
FROM ${PYTHON_IMAGE}

RUN apt-get update && apt-get install -y --no-install-recommends \
        libgmp10 libmpfr6 libmpc3 \
        libsasl2-2 libldap2 \
        libxml2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"


COPY --from=cdoc /opt/cdoc/bin/cdoc-tool /usr/local/bin/cdoc-tool
COPY --from=cdoc /opt/cdoc/lib/libcdoc.so* /usr/local/lib/

COPY --from=digidoc /opt/digidoc /opt/digidoc
COPY --from=digidoc /etc/opt/digidoc /etc/opt/digidoc
RUN ln -s /opt/digidoc/bin/digidoc-tool /usr/local/bin/digidoc-tool \
    && echo /opt/digidoc/lib > /etc/ld.so.conf.d/digidoc.conf
RUN ldconfig

RUN python -c "import gmpy2, ldap" && cdoc-tool 2>&1 | grep -q '^Usage:' \
    && digidoc-tool 2>&1 | grep -q 'Usage:'

WORKDIR /app
COPY src/ ./src

CMD ["python", "-m", "src.bot"]
