# CGL Linux analysis container — disk/memory image stages run here.
# Debian trixie, pinned. bulk_extractor and volatility3 are not shipped in
# Debian trixie main, so bulk_extractor builds from the pinned upstream
# release and volatility3 installs from the pinned PyPI release.
# Build:  docker build -f analysis/Dockerfile -t cgl-analysis .
# Check:  docker run --rm cgl-analysis python3 /opt/cgl/ftp_linux.py --doctor
FROM debian:trixie

ENV DEBIAN_FRONTEND=noninteractive PIP_BREAK_SYSTEM_PACKAGES=1

# Apt-pinned forensic packages (versions from trixie Packages index).
# Build deps for bulk_extractor are installed, used, then removed below;
# runtime libs (libewf/libafflib/libfuzzy/libpq) stay.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git python3 python3-pip \
      tshark=4.4.19-0+deb13u1 \
      tcpdump=4.99.5-2 \
      sleuthkit=4.12.1+dfsg-3 \
      ewf-tools=20140816-1+b1 \
      afflib-tools=3.7.21-1 \
      qemu-utils=1:10.0.13+ds-0+deb13u1 \
      python3-plaso=20241006-3 \
      build-essential pkg-config autoconf automake libtool \
      flex libabsl-dev libexpat1-dev libre2-dev libssl-dev \
      libsqlite3-dev \
      libewf-dev libafflib-dev libfuzzy-dev libpq-dev zlib1g-dev \
 && ln -s /usr/bin/plaso-log2timeline /usr/local/bin/log2timeline \
 && ln -s /usr/bin/plaso-psort /usr/local/bin/psort \
 && rm -rf /var/lib/apt/lists/*

# bulk_extractor v2.1.0 (pinned upstream release; no Debian package).
# Purge build-only packages only (no --auto-remove: runtime libs
# such as libre2-11/libabsl/libewf2 must stay for bulk_extractor).
RUN git clone --depth 1 --recursive --branch v2.1.0 \
      https://github.com/simsong/bulk_extractor.git /tmp/bulk_extractor \
 && cd /tmp/bulk_extractor \
 && ./bootstrap.sh \
 && LDFLAGS="-Wl,--push-state" ./configure --disable-shared --without-postgres --without-afflib \
 && make -j"$(nproc)" \
 && make install \
 && strip /usr/local/bin/bulk_extractor \
 && apt-get purge -y build-essential pkg-config autoconf \
 automake libtool flex libabsl-dev libexpat1-dev libre2-dev \
 libssl-dev libsqlite3-dev \
 libewf-dev libafflib-dev libfuzzy-dev libpq-dev \
      zlib1g-dev git curl \
 && rm -rf /tmp/bulk_extractor /var/lib/apt/lists/*

# volatility3 pinned from PyPI (no Debian package).
RUN pip3 install --no-cache-dir "volatility3==2.28.2"

COPY public/ftp_linux.py /opt/cgl/ftp_linux.py
# ftp_linux.py imports ftp_win.csvio from its own directory.
COPY public/ftp_win/__init__.py public/ftp_win/csvio.py /opt/cgl/ftp_win/

# Smoke check at build time: every doctor tool must be present.
RUN python3 /opt/cgl/ftp_linux.py --doctor

WORKDIR /work
CMD ["python3", "/opt/cgl/ftp_linux.py", "--doctor"]
