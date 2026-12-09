#!/bin/sh
# Fetch ET Open rules (cached in the suricata-lib volume), then sniff the shared dummy interface.
set -eu
IFACE="${IFACE:-dummy0}"
MAX_MB="${LOG_MAX_MB:-200}"     # copy-truncate eve.json/stats.log/fast.log above this size, keep 1 backup
until [ -e "/sys/class/net/$IFACE" ]; do echo "suricata: waiting for $IFACE"; sleep 2; done
if [ ! -s /var/lib/suricata/rules/suricata.rules ] || [ "${UPDATE_RULES:-yes}" = "yes" ]; then
  suricata-update --no-test --no-reload -q || echo "suricata: rule update failed, using cached rules" >&2
fi
(
  while :; do
    sleep 60
    for f in /var/log/suricata/eve.json /var/log/suricata/stats.log /var/log/suricata/fast.log; do
      [ -f "$f" ] || continue
      if [ "$(du -m "$f" | cut -f1)" -ge "$MAX_MB" ]; then
        cp "$f" "$f.1" && : > "$f"   # Suricata opens logs in append mode, so truncation is safe
      fi
    done
  done
) &
exec /docker-entrypoint.sh -i "$IFACE" -k none ${SURICATA_EXTRA_ARGS:-}
