#!/bin/sh
# Fixture: host firewall scripts that leave the default open.
iptables -P INPUT ACCEPT   # RINGSMARK604L open default
ip6tables -P FORWARD ACCEPT
ufw default allow incoming
nft add chain inet shell input '{ type filter hook input priority 0; policy accept; }'
