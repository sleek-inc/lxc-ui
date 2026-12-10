# Networking

[Back to the README](../README.md)

A container gets its address in one of two ways.

**Private, behind NAT (the default).** Each tenant has its own Incus bridge `lxtN` on `10.87.N.0/24`. The engine's dnsmasq hands out addresses by DHCP and NATs traffic out through the host. An ACL keeps tenants off each other's bridges, MAC and IPv4 filtering stops a container from borrowing another's address, and the host firewall lets containers reach only DHCP and DNS on their own bridge. This is the right choice on a public network.

**On the LAN.** On a private network the operator can let a tenant put containers on the LAN itself:

```sh
sudo lxc-uictl network lan enable --range 192.168.1.224/27 --dry-run   # then without --dry-run
sudo lxc-uictl tenant lan alice@example.com --grant
```

`network lan enable` reads the uplink, subnet, gateway and name servers from the kernel's default route, the uplink's address and the resolver (`/run/systemd/resolve/resolv.conf` where systemd-resolved runs, so not `127.0.0.53`). `--interface`, `--gateway` and `--dns` override what it finds. It creates the Incus macvlan network `lxcui-lan` on the uplink and records everything in `/etc/lxc-ui/lan.json`. The range must lie outside the LAN's DHCP pool; lxc-ui cannot see the pool, so that part is on the operator.

A macvlan host cannot talk to its own macvlan containers over the uplink, so lxc-uictl also creates `lxcui-shim`, a macvlan interface of the host's on the same uplink. It takes the first address of the range and routes the rest of the range through itself, over rtnetlink, with no change to the host's own address or routes. `lxc-ui-lan.service` puts it back at boot. Containers that took a DHCP address outside the range are reachable from the LAN but not from the host.

A granted tenant gets a slice of the range (16 addresses unless `--addresses` says otherwise), and its launch form offers three networks:

| Choice | What the container gets |
|---|---|
| LAN, fixed address (default) | An address from the tenant's slice, prefilled with the first free one, plus the LAN's prefix, gateway and DNS, written through `cloud-init.network-config`. The image's `/cloud` variant is used for this. Alpine's cloud-init ignores the name servers there, so on Alpine they are also written through `cloud-init.user-data`. |
| LAN, address from the LAN's DHCP | The LAN's own DHCP server picks. |
| Private, behind NAT | The tenant's bridge, as above. |

LAN containers are on the LAN: they can reach every device there, and the tenant ACL, the address filters and the host firewall's bridge rules do not apply to them. Grant LAN access only to tenants you trust on that network. `lxc-uictl verify` fails if a project can reach `lxcui-lan` without a grant in `lan.json`, and `repair tenancy` takes such access away. The uplink must be wired: macvlan does not work over Wi-Fi.
