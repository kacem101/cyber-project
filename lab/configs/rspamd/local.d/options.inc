# Lab-only overrides for Rspamd 4.x (mounted at /etc/rspamd/local.d).
# Rspamd configuration uses the image defaults plus these local.d merges.

dns {
  nameserver = ["10.77.0.53"];
  timeout = 2s;
  retransmits = 3;
}

# Rspamd's default local_addrs includes RFC1918, which would treat lab senders
# (10.77.0.40 legit, 10.77.0.99 simulated) as trusted local clients and skip
# SPF/DKIM/DMARC authentication entirely. Restrict local_addrs to loopback so
# every lab sender is authenticated like an external SMTP client.
local_addrs = "127.0.0.0/8, ::1";
