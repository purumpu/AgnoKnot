# 2026-12-03 09:20:11 by RouterOS 7.16.2
# software id =
#
/interface bridge
add name=bridge1 protocol-mode=rstp vlan-filtering=yes
/interface ethernet
set [ find default-name=ether1 ] comment=oob
set [ find default-name=ether2 ] comment=sw1
set [ find default-name=ether3 ] comment=sw2
set [ find default-name=ether4 ] comment=srv1
/interface vlan
add interface=bridge1 name=vlan20 vlan-id=20
/interface bridge port
add bridge=bridge1 frame-types=admit-only-vlan-tagged interface=ether2
add bridge=bridge1 frame-types=admit-only-vlan-tagged interface=ether3
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface=ether4 pvid=10
/interface bridge vlan
add bridge=bridge1 tagged=ether2,ether3 untagged=ether4 vlan-ids=10
add bridge=bridge1 tagged=bridge1,ether2,ether3 vlan-ids=20
/ip vrf
add interfaces=ether1 name=mgmt
/ip address
add address=10.255.0.31/24 interface=ether1 network=10.255.0.0
add address=10.0.20.2/24 interface=vlan20 network=10.0.20.0
/ip route
add dst-address=0.0.0.0/0 gateway=10.255.0.1@mgmt routing-table=mgmt
/ip service
set ssh vrf=mgmt
/ip dns
set servers=10.255.0.10
/system identity
set name=dist1
/system logging action
add name=remote1 remote=10.255.0.10 target=remote
/system logging
add action=remote1 topics=info
/system note
set note="Authorized access only" show-at-login=yes
/system ntp client
set enabled=yes servers=10.255.0.10
