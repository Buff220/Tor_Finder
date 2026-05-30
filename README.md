# Basic (bidirectional, checks both src+dst)
sudo python3 main.py

# Aggressive — fetches TLS cert + server descriptor per relay
sudo python3 main.py --aggressive

# Only detect Tor nodes sending traffic TO you (inbound)
sudo python3 main.py --src-only

# Check specific IPs manually + aggressive OSINT
python3 main.py --check-ips 109.70.100.247 --aggressive

# Force re-download of tor_ips.txt
sudo python3 main.py --force-refresh
