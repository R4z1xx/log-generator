FROM alpine:3.20
RUN apk add --no-cache tcpreplay iproute2 coreutils
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ip link show "${IFACE:-dummy0}" >/dev/null
ENTRYPOINT ["/entrypoint.sh"]
