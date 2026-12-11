# LabLink update mirror (see README.md). No keys, no secrets.
FROM alpine:3.20
RUN apk add --no-cache curl openssl jq ca-certificates
COPY mirror.sh /usr/local/bin/lablink-update-mirror
COPY update-public.pem /etc/lablink/update-public.pem
USER 10002:10002
HEALTHCHECK --interval=5m --timeout=10s \
  CMD [ -f /tmp/last-ok ] && [ $(( $(date +%s) - $(cat /tmp/last-ok) )) -lt 7200 ]
ENTRYPOINT ["/usr/local/bin/lablink-update-mirror"]
