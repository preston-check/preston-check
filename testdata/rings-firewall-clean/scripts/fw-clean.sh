#!/bin/sh
iptables -P INPUT DROP
ip6tables -P INPUT DROP
ufw default deny incoming
nft add chain inet clean input '{ type filter hook input priority 0; policy drop; }'
