#!/bin/sh
# Lab only: writes a fake SSH brute force + successful login into the log the
# web01 agent watches. Wazuh then raises:
#   5712  level 10  brute force (non-existent users)
#   5763  level 10  brute force (authentication failed)
#   40112 level 12  failures followed by a success
# Run inside the agent container:  docker exec wazuh-alert-lab-web01-1 sh /simulate-attack.sh
LOG=/var/log/test-auth.log
IP=${1:-203.0.113.50}
ts() { date '+%b %e %H:%M:%S'; }

for i in $(seq 1 10); do
  for u in admin oracle test deploy; do
    echo "$(ts) web01 sshd[$((3000+i))]: Failed password for invalid user $u from $IP port $((40000+i)) ssh2" >> $LOG
  done
done
for i in $(seq 1 9); do
  echo "$(ts) web01 sshd[3100]: Failed password for root from $IP port 5110$i ssh2" >> $LOG
done
sleep 2
echo "$(ts) web01 sshd[3101]: Accepted password for root from $IP port 55555 ssh2" >> $LOG
echo "attack from $IP written to $LOG"
