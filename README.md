# llm-vm-proxycontainers

docker containers that stand between an agent vm and the internet: two that
inject credentials into ollama cloud and github api requests, and one that
allowlists every other web request the vm makes (dependency fetching through
the standard http proxy protocol).

- ollamac-credsproxy :8080 — the harness's ollama requests, api key attached
- github-credsproxy :8081 — git fetch/push, token attached, repos allowlisted
- web-egressproxy :8082 — everything else: https via CONNECT and http via
  proxy-form, forwarded only for the hostnames in its allowlist

if connecting with a vm through NAT, boot up the vm before starting the containers.

containers are started individually with `docker compose up`

## vm side

the vm holds no upstream secrets; its configuration points at the three
proxies on the host gateway address (libvirt: 192.168.122.1)

	git remote add origin http://publish:CLIENT_TOKEN@192.168.122.1:8081/owner/repo.git
	config/ollama_config.json base_url: http://192.168.122.1:8080

	export http_proxy=http://192.168.122.1:8082
	export https_proxy=http://192.168.122.1:8082
	export no_proxy=192.168.122.1,10.0.2.2,localhost

no_proxy matters: it matches by address, not port, and keeps the two creds
proxies' traffic direct instead of round-tripping through the web proxy (which
refuses gateway-addressed requests with a reminder if it is ever missed).
each container's README.md has its configuration and security notes.

## lock down vm networking

        sudo virsh -c qemu:///system nwfilter-define vm-egress-filter.xml
        sudo virsh -c qemu:///system edit <vm-name>

then add a filterref in the network interface block

        <interface type='network'>
            <mac address='52:54:00:xx:xx:xx'/>
            <source network='default'/>
            <model type='virtio'/>
            <filterref filter='vm-egress-proxies'/>
        </interface>

after a restart, the vm should only be able to make outgoing connections to the containers

### note: only use bridge-layer protocol elements in this filter

`vm-egress-filter.xml` deliberately uses only `arp`/`ip`/`ipv6` elements (no
`tcp`/`udp`). On libvirt installs with the nftables firewall backend (the
default on newer distros), tcp/udp-level rules are instantiated behind the
catch-all drop rules, which silently drops traffic the filter was meant to
allow (symptom: ARP still works, all TCP times out). The committed filter
stays correct on both backends; the cost is that its allow rule is "any IPv4
to 192.168.122.1" instead of "tcp :8080/:8081 only". To get port-scoped rules,
set `firewall_backend = "iptables"` in `/etc/libvirt/network.conf`, restart
libvirtd, fully restart the vm (so the chains re-instantiate), and re-add the
tcp/udp port rules.