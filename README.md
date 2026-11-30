# llm-vm-proxycontainers

docker containers that inject credentials into ollama cloud and github api requests.

if connecting with a vm through NAT, boot up the vm before starting the containers.

containers are started individually with `docker compose up`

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