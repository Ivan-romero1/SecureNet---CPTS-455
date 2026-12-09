FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS curl-build
# Alpine's packaged curl omits HTTP/3. Build against its native multiarch
# ngtcp2/GnuTLS libraries, rather than using amd64 emulation.
ARG CURL_VERSION=8.23.0
ARG CURL_SHA512=69cf0feafdc79fbad007cf2fc977b777ce6ccb05d01afd17b5a42f8bedbfcc342fc3a48193faa7f3eafe6800cd7d07948916e8733db1b9de60287ed06219b840
RUN apk add --no-cache build-base pkgconf wget xz ca-certificates \
    gnutls-dev nghttp2-dev nghttp3-dev ngtcp2-dev ngtcp2-gnutls
WORKDIR /build
RUN wget -q "https://curl.se/download/curl-${CURL_VERSION}.tar.xz" \
    && echo "${CURL_SHA512}  curl-${CURL_VERSION}.tar.xz" | sha512sum -c - \
    && tar -xf "curl-${CURL_VERSION}.tar.xz" \
    && cd "curl-${CURL_VERSION}" \
    && ./configure --prefix=/usr/local --with-gnutls --with-nghttp2 \
         --with-nghttp3 --with-ngtcp2 --without-libpsl --disable-static \
    && make -j2 \
    && make install

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache ca-certificates gnutls nghttp2-libs nghttp3 ngtcp2 \
    ngtcp2-gnutls iperf3 iproute2 iputils bind-tools
COPY --from=curl-build /usr/local/ /usr/local/
RUN curl --version \
    && curl --version | grep -E '^Features:.*HTTP2.*HTTP3' \
    && curl --help all | grep -- --http3-only
COPY scripts/ /scripts/
