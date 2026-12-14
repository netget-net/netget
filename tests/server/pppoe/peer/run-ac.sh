#!/bin/sh
# rp-pppoe's pppoe-server, a third-party access concentrator, for NetGet's PPPoE client.
#
#   run-ac.sh AUTH USER PASSWORD AC_NAME SERVICE
#
# AUTH is pap or chap. The relay listens on UDP 9000 inside the container; the test publishes
# it on the host's loopback and points NetGet's client (`transport: "udp"`) at it.
# pppoe-server spawns pppd for each session; pppd and pppoe-server log to syslog, which
# busybox syslogd writes to stdout.
set -eu
auth=$1 user=$2 pass=$3 ac_name=$4 service=$5

ip link add pe0 type veth peer name pe1
ip link set pe0 up
ip link set pe1 up
ip link set pe1 promisc on

cat > /etc/ppp/pppoe-server-options <<EOF
require-$auth
lcp-echo-interval 0
ms-dns 192.0.2.53
ms-dns 192.0.2.54
debug
EOF
printf '"%s" * "%s" *\n' "$user" "$pass" > /etc/ppp/pap-secrets
printf '"%s" * "%s" *\n' "$user" "$pass" > /etc/ppp/chap-secrets
chmod 600 /etc/ppp/pap-secrets /etc/ppp/chap-secrets

# pppoe-server starts pppd with stdin, stdout and stderr closed, and pppd 2.5 started that way
# dies before it logs anything (the session is "created" and "closed" in the same second).
# This wrapper only gives pppd a stderr to log to; it adds `logfd 2` and changes nothing else.
printf '#!/bin/sh\nexec /usr/sbin/pppd "$@" logfd 2 2>>/tmp/pppd-ac.log\n' > /peer/pppd-logged
chmod +x /peer/pppd-logged
: > /tmp/pppd-ac.log
tail -F /tmp/pppd-ac.log &

syslogd -n -O - &
python3 -u /peer/relay.py pe1 listen 9000 &
echo "run-ac: pppoe-server $(pppoe-server -h 2>&1 | grep Version) with pppd $(pppd --version 2>&1)"
exec pppoe-server -F -q /peer/pppd-logged -I pe0 -C "$ac_name" -S "$service" \
    -L 10.67.15.1 -R 10.67.15.2 -N 4
