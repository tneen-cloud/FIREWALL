#!/bin/bash
# Script to find and block common IP checking service IPs

echo "Finding IP addresses of common IP checking services..."
echo ""

SERVICES=(
    "whatismyipaddress.com"
    "whatismyip.com"
    "iplocation.net"
    "ip-api.com"
    "ipinfo.io"
    "geoiplookup.net"
    "myip.com"
    "ipify.org"
)

echo "IP Addresses to block:"
echo "======================"

for service in "${SERVICES[@]}"; do
    IP=$(getent hosts "$service" 2>/dev/null | awk '{print $1}' | head -1)
    if [ -n "$IP" ]; then
        echo "$service: $IP"
    else
        echo "$service: (not found - may use multiple IPs)"
    fi
done

echo ""
echo "To block these:"
echo "1. Add the IPs above to your firewall rules"
echo "2. Or use browser extensions (uBlock Origin, Privacy Badger)"
echo "3. Or use a VPN to hide your real IP"
echo ""
echo "Note: Blocking at firewall level requires knowing all IPs"
echo "Browser extensions are more effective for this use case"

