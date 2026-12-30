# Tidegate als Container. Bauen im Projektordner: docker build -t tidegate .
ARG BASE=debian:trixie-slim
FROM ${BASE}
COPY deploy/packages /tmp/packages
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $(cat /tmp/packages) wireguard-go ca-certificates \
 && rm -rf /var/lib/apt/lists/* /tmp/packages
COPY --chmod=0755 tidegate /usr/local/sbin/tidegate
COPY --chmod=0755 docker/entrypoint.sh /usr/local/sbin/tidegate-entrypoint
COPY LICENSE FONT-LICENSE.txt /usr/share/doc/tidegate/
RUN useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tidegate-web \
 && install -d -m 0700 -o tidegate-web -g tidegate-web /var/lib/tidegate-web
ENV TIDEGATE_CONTAINER=1
VOLUME /etc/tidegate /var/lib/tidegate-web
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["tidegate", "health"]
ENTRYPOINT ["tidegate-entrypoint"]
