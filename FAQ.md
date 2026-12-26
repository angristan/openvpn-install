# FAQ

**Q:** The script has been updated since I installed OpenVPN. How do I update?

**A:** You can't. Managing updates and new features from the script would require way too much work. Your only solution is to uninstall OpenVPN and reinstall with the updated script.

You can, of course, it's even recommended, update the `openvpn` package with your package manager.

---

**Q:** How do I renew certificates before they expire?

**A:** Use the CLI commands to renew certificates:

```bash
# Renew a client certificate
./openvpn-install.sh client renew alice

# Renew with custom validity period (365 days)
./openvpn-install.sh client renew alice --cert-days 365

# Renew the server certificate
./openvpn-install.sh server renew
```

For client renewals, a new `.ovpn` file will be generated that you need to distribute to the client. For server renewals, the OpenVPN service will need to be restarted (the script will prompt you).

---

**Q:** How do I check for DNS leaks?

**A:** Go to [browserleaks.com](https://browserleaks.com/dns) or [ipleak.net](https://ipleak.net/) (both perform IPv4 and IPv6 check) with your browser. Your IP should not show up (test with and without the VPN). The DNS servers should be the ones you selected during the setup, not your IP address nor your ISP's DNS servers' addresses. [AnonymFlow's DNS leak test](https://www.anonymflow.com/en/tools/dns-leak-test) is a third option: it lists each resolver that answered its lookups and flags any that sits outside the country your connection exits from.

---

**Q:** How do I fix DNS leaks?

**A:** On Windows, the client config includes the `block-outside-dns` option, which stops Windows from sending DNS queries outside the VPN.

On Linux, OpenVPN 2.7 and newer apply the DNS servers that the VPN server pushes, with the built-in `--dns-updown` script. It works with `systemd-resolved`, `resolvconf` and a plain `/etc/resolv.conf`. You don't need to change the `.ovpn` file, unless it already sets an `--up` script: in that case OpenVPN doesn't run `--dns-updown`.

With OpenVPN 2.6 and older, add a helper script to your `.ovpn` file. On Debian and Ubuntu, the `openvpn` package ships one for `resolvconf`:

```
script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
```

If your system uses `systemd-resolved`, install the `openvpn-systemd-resolved` package and add these lines instead:

```
script-security 2
up /etc/openvpn/update-systemd-resolved
up-restart
down /etc/openvpn/update-systemd-resolved
down-pre
```

---

**Q:** IPv6 is not working on my Hetzner VM

**A:** This an issue on their side. See <https://angristan.xyz/fix-ipv6-hetzner-cloud/>

---

**Q:** DNS is not working on my Linux client

**A:** See "How do I fix DNS leaks?" question

---

**Q:** NetworkManager can't import my `.ovpn` file

**A:** If the server was installed with `--auth-mode fingerprint`, its client files have no CA certificate. They use `peer-fingerprint` instead. NetworkManager's OpenVPN plugin needs a CA certificate and doesn't support `peer-fingerprint`, so it can't import these files.

If you need NetworkManager, install the server with the default PKI mode. Otherwise, start the profile with `sudo openvpn --config client.ovpn`, or copy it to `/etc/openvpn/client/client.conf` and run `systemctl start openvpn-client@client`.

---

**Q:** Why are there no timestamps in my OpenVPN log file?

**A:** The server logs to the systemd journal by default. `journalctl -u openvpn-server@server` shows the logs with timestamps. The service runs OpenVPN with `--suppress-timestamps`, so lines don't get a second timestamp in the journal.

If you added `log` or `log-append` to `server.conf` to write a log file, remove `--suppress-timestamps` from the `ExecStart` line in `/etc/systemd/system/openvpn-server@.service`, then run:

```bash
systemctl daemon-reload
systemctl restart openvpn-server@server
```

---

**Q:** What sysctl and firewall changes are made by the script?

**A:** If firewalld is active, the script uses `firewall-cmd --permanent` to configure scoped rich rules. If nftables is active, it creates `/etc/nftables/openvpn.nft`. Otherwise, iptables rules are saved at `/etc/iptables/add-openvpn-rules.sh` and `/etc/iptables/rm-openvpn-rules.sh`, managed by `/etc/systemd/system/iptables-openvpn.service`.

Sysctl options are at `/etc/sysctl.d/99-openvpn.conf`

---

**Q:** I use nftables. Clients can't connect, or they connect but can't reach anything.

**A:** The script adds its rules in separate tables (`inet openvpn`, `ip openvpn-nat` and `ip6 openvpn-nat`). In nftables, an `accept` only ends the chain it is in. If another table, such as your own `inet filter` table, drops packets in its `input` or `forward` chain, it still drops OpenVPN traffic.

When a chain drops by default (`policy drop`), the script warns during installation and prints the rules to add. A chain that ends with a `drop` or `reject` rule has the same effect. Allow OpenVPN in that chain, for example with UDP port 1194:

```nft
chain input {
    udp dport 1194 accept
    iifname "tun*" accept
    # ... your other rules
}

chain forward {
    iifname "tun*" accept
    oifname "tun*" ct state established,related accept
    # ... your other rules
}
```

Unlike an `accept`, a `drop` is final in nftables, so the script's access policy still applies to VPN traffic.

---

**Q:** How can I access other clients connected to the same OpenVPN server?

**A:** Enable client-to-client access during installation:

```bash
./openvpn-install.sh install --client-to-client
```

It is disabled by default. The installer configures both OpenVPN and the firewall so the policy also applies when Data Channel Offload (DCO) is active.

---

**Q:** My router can't connect

**A:**

- `Options error: No closing quotation (") in config.ovpn:46` :

  type `yes` when asked to customize encryption settings and choose `tls-auth`

---

**Q:** How can I access computers on the OpenVPN server's LAN?

**A:** Specify the LAN during installation:

```bash
./openvpn-install.sh install --local-network 192.168.1.0/24
```

Repeat `--local-network` to expose more than one server-side network. Using `--local-network` alone keeps the default full-tunnel internet routing enabled. Add `--no-route-internet` if only the selected server-side networks should use the VPN.

This feature is mainly for OpenVPN servers installed at home. During interactive installation, enabling LAN access shows directly connected private networks as one editable, comma-separated list. Review the list because it can include cloud VPC or container networks. LAN access remains disabled by default, and non-interactive installation never detects networks automatically.

The installer pushes the route, permits only the selected destination, and adds destination-scoped NAT. LAN computers therefore see the connection as coming from the OpenVPN server and do not need a return route to the VPN subnet.

Do not use a LAN CIDR that overlaps the VPN subnet. An overlap with the client's current LAN can also prevent the route from working.

---

**Q:** How can I add multiple users in one go?

**A:** Here is a sample Bash script to achieve this:

```bash
#!/bin/bash
userlist=(user1 user2 user3)

for user in "${userlist[@]}"; do
  ./openvpn-install.sh client add "$user"
done
```

From a list in a text file:

```bash
#!/bin/bash
while read -r user; do
  ./openvpn-install.sh client add "$user"
done < users.txt
```

To add password-protected clients:

```bash
#!/bin/bash
./openvpn-install.sh client add alice --password "secretpass123"
```

---

**Q:** How do I change the default `.ovpn` file created for future clients?

**A:** You can edit the template out of which `.ovpn` files are created by editing `/etc/openvpn/server/client-template.txt`

---

**Q:** For my clients, how can I route only an internal network through the VPN?

**A:** Disable internet routing and specify the server-side network during installation:

```bash
./openvpn-install.sh install \
  --no-route-internet \
  --local-network 10.0.0.0/8
```

The client's normal internet route and DNS remain unchanged.

---

**Q:** How do I configure split-tunnel mode on the server?

**A:** Use `--no-route-internet`. Add each server-side network that should use the tunnel:

```bash
./openvpn-install.sh install \
  --no-route-internet \
  --local-network 10.0.0.0/8 \
  --local-network 192.168.1.0/24
```

The installer does not push internet routes, leak-blocking directives, or VPN DNS in this mode.

---

**Q:** I have enabled IPv6 and my VPN client gets an IPv6 address. Why do I reach the sites or other dual-stacked destinations via IPv4 only?

**A:** This is because inside the tunnel you don't get a publicly routable IPv6 address, instead you get an ULA (Unlique Local Lan) address. Operating systems don't prefer this all the time. You can fix this in your operating system policies as it's unrelated to the VPN itself:

Windows (commands needs to run cmd.exe as Administrator):

```
netsh interface ipv6 add prefixpolicy fd00::/8 3 1
```

Linux:

edit `/etc/gai.conf` and uncomment the following line and also change its value to `1`:

```
label fc00::/7      1
```

This will not work properly unless you add you your VPN server `server.conf` one or two lines to push at least 1 (one) IPv6 DNS server. Most providers have IPv6 servers as well, add two more lines of `push "dhcp-option DNS <IPv6>"`

---

**Q:** How can I run OpenVPN on port 443 alongside a web server?

**A:** Use OpenVPN's `port-share` feature to multiplex both services on the same port. When OpenVPN receives non-VPN traffic, it forwards it to your web server.

1. During installation, select **TCP** and port **443**
2. Configure your web server to listen on a different port (e.g., 8443)
3. Add to `/etc/openvpn/server/server.conf`:

   ```
   port-share 127.0.0.1 8443
   ```

4. Restart OpenVPN: `systemctl restart openvpn-server@server`

This is useful when your network only allows outbound connections on port 443. Note that TCP has worse performance than UDP for VPN traffic due to head-of-line blocking, so only use this when necessary.
