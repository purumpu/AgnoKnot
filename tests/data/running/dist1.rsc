# 2026-12-03 09:20:11 by RouterOS 7.24.5
# system id = example
#
/interface bridge
add name=bridge1 protocol-mode=rstp vlan-filtering=yes
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] comment=sw1 disable-running-check=no
set [ find default-name=ether3 ] comment=sw2 disable-running-check=no
set [ find default-name=ether4 ] comment=srv1 disable-running-check=no
/interface vlan
add interface=bridge1 name=vlan20 vlan-id=20
/interface list
add comment=clab-mgmt name=clab-management
add comment=clab-mgmt exclude=clab-management include=static name=clab-discovery
/interface bridge port
add bridge=bridge1 frame-types=admit-only-vlan-tagged interface=ether2
add bridge=bridge1 frame-types=admit-only-vlan-tagged interface=ether3
add bridge=bridge1 frame-types=admit-only-untagged-and-priority-tagged \
    interface=ether4 pvid=10
/interface bridge vlan
add bridge=bridge1 tagged=ether2,ether3 untagged=ether4 vlan-ids=10
add bridge=bridge1 tagged=bridge1,ether2,ether3 vlan-ids=20
/ip vrf
add comment=clab-mgmt interfaces=ether1 name=mgmt
/ip neighbor discovery-settings
set discover-interface-list=clab-discovery
/interface list member
add comment=clab-mgmt interface=ether1 list=clab-management
/ip address
add address=10.255.0.31/24 comment=clab-mgmt interface=ether1 network=10.255.0.0
add address=10.0.20.2/24 interface=vlan20 network=10.0.20.0
/ip dhcp-client
add disabled=yes interface=ether1 name=client1
/ip dns
set servers=10.255.0.10 vrf=mgmt
/ip route
add comment=clab-mgmt dst-address=0.0.0.0/0 gateway=10.255.0.1@mgmt routing-table=mgmt
/ipv6 route
add comment=clab-mgmt dst-address=::/0 gateway=fd00:255::1@mgmt routing-table=mgmt
/ip service
set ssh vrf=mgmt
set telnet vrf=mgmt
set www vrf=mgmt
set www-ssl vrf=mgmt
set winbox vrf=mgmt
set api vrf=mgmt
set api-ssl vrf=mgmt
/ipv6 address
add address=fd00:255::5 advertise=no comment=clab-mgmt interface=ether1
/ipv6 nd
add interface=ether1 ra-lifetime=none
/snmp
set vrf=mgmt
/system identity
set name=dist1
/system logging action
add name=remote1 remote=10.255.0.10 target=remote vrf=mgmt
/system logging
add action=remote1 topics=info
/system note
set note="Authorized access only" show-at-login=yes
/system ntp client
set enabled=yes servers=10.255.0.10 vrf=mgmt
