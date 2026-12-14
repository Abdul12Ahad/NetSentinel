
import struct
import socket


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def ip_bytes(ip):
    return socket.inet_aton(ip)


def create_arp_packet(sender_mac, sender_ip, target_ip):
    destination_mac = "ff:ff:ff:ff:ff:ff"

    ethernet = (
        mac_bytes(destination_mac)
        + mac_bytes(sender_mac)
        + struct.pack("!H", 0x0806)
    )

    arp = struct.pack(
        "!HHBBH",
        1,          # Ethernet
        0x0800,     # IPv4
        6,          # MAC length
        4,          # IPv4 length
        1           # ARP request
    )

    arp += (
        mac_bytes(sender_mac)
        + ip_bytes(sender_ip)
        + b"\x00" * 6
        + ip_bytes(target_ip)
    )

    return ethernet + arp


def write_pcap(filename, packets):
    with open(filename, "wb") as f:
        # PCAP global header
        f.write(struct.pack(
            "<IHHIIII",
            0xa1b2c3d4,
            2,
            4,
            0,
            0,
            65535,
            1
        ))

        for timestamp, packet in packets:
            seconds = int(timestamp)
            microseconds = int((timestamp - seconds) * 1_000_000)

            f.write(struct.pack(
                "<IIII",
                seconds,
                microseconds,
                len(packet),
                len(packet)
            ))

            f.write(packet)


router_mac = "aa:bb:cc:dd:ee:01"
attacker_mac = "11:22:33:44:55:66"
device_mac = "aa:bb:cc:dd:ee:02"

router_ip = "192.168.1.1"
device_ip = "192.168.1.10"

# Normal ARP traffic
clean_packets = [
    (1.0, create_arp_packet(router_mac, router_ip, device_ip)),
    (2.0, create_arp_packet(device_mac, device_ip, router_ip)),
    (3.0, create_arp_packet(router_mac, router_ip, device_ip)),
]

# Normal traffic followed by an IP-to-MAC conflict
spoof_packets = [
    (1.0, create_arp_packet(router_mac, router_ip, device_ip)),
    (2.0, create_arp_packet(device_mac, device_ip, router_ip)),
    (3.0, create_arp_packet(attacker_mac, router_ip, device_ip)),
    (4.0, create_arp_packet(attacker_mac, router_ip, device_ip)),
    (5.0, create_arp_packet(attacker_mac, router_ip, device_ip)),
]

write_pcap("clean.pcap", clean_packets)
write_pcap("arp_spoof.pcap", spoof_packets)

print("Created clean.pcap")
print("Created arp_spoof.pcap")
