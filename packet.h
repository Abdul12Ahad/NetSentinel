#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

inline uint16_t be16(const uint8_t* p)
{
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

inline uint32_t be32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) |
           (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8)  |
           uint32_t(p[3]);
}

inline std::string macToString(const uint8_t* p)
{
    char buf[18];

    std::snprintf(
        buf,
        sizeof buf,
        "%02x:%02x:%02x:%02x:%02x:%02x",
        p[0], p[1], p[2], p[3], p[4], p[5]
    );

    return buf;
}

inline std::string ipToString(const uint8_t* p)
{
    char buf[16];

    std::snprintf(
        buf,
        sizeof buf,
        "%u.%u.%u.%u",
        p[0], p[1], p[2], p[3]
    );

    return buf;
}

enum class Kind
{
    Other,
    Arp,
    Tcp,
    Udp,
    Icmp,
    OtherIp
};

struct Parsed
{
    Kind kind = Kind::Other;
    size_t length = 0;
    uint16_t etherType = 0;

    std::string srcMac, dstMac;

    uint16_t arpOp = 0;

    std::string arpSenderMac;
    std::string arpSenderIp;
    std::string arpTargetIp;

    uint8_t proto = 0;

    std::string srcIp;
    std::string dstIp;

    uint16_t srcPort = 0;
    uint16_t dstPort = 0;

    uint8_t tcpFlags = 0;

    bool dnsQuery = false;
    std::string dnsName;
};

inline std::string parseDnsName(
    const uint8_t* d,
    size_t n,
    size_t pos
)
{
    std::string name;

    while (pos < n)
    {
        uint8_t len = d[pos++];

        if (len == 0)
            break;

        if (len > 63 || pos + len > n)
            break;

        if (!name.empty())
            name += '.';

        for (size_t i = 0; i < len; i++)
        {
            char c = static_cast<char>(d[pos + i]);

            name += (c >= 0x20 && c <= 0x7e) ? c : '?';
        }

        pos += len;
    }

    return name;
}

inline bool parsePacket(
    const uint8_t* d,
    size_t n,
    Parsed& out
)
{
    out = Parsed{};
    out.length = n;

    if (n < 14)
        return false;

    out.dstMac = macToString(d);
    out.srcMac = macToString(d + 6);
    out.etherType = be16(d + 12);

    if (out.etherType == 0x0806)
    {
        if (n < 14 + 28)
            return false;

        const uint8_t* a = d + 14;

        bool ethernetIpv4 =
            be16(a) == 1 &&
            be16(a + 2) == 0x0800 &&
            a[4] == 6 &&
            a[5] == 4;

        if (!ethernetIpv4)
            return false;

        out.kind = Kind::Arp;
        out.arpOp = be16(a + 6);

        out.arpSenderMac = macToString(a + 8);
        out.arpSenderIp = ipToString(a + 14);
        out.arpTargetIp = ipToString(a + 24);

        return true;
    }

    if (out.etherType != 0x0800)
        return true;

    if (n < 14 + 20)
        return false;

    const uint8_t* ip = d + 14;

    if ((ip[0] >> 4) != 4)
        return false;

    size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;

    if (ihl < 20 || n < 14 + ihl)
        return false;

    out.kind = Kind::OtherIp;
    out.proto = ip[9];

    out.srcIp = ipToString(ip + 12);
    out.dstIp = ipToString(ip + 16);

    bool firstFragment = (be16(ip + 6) & 0x1FFF) == 0;

    if (!firstFragment)
        return true;

    const uint8_t* l4 = ip + ihl;
    size_t l4len = n - 14 - ihl;

    if (out.proto == 6 && l4len >= 14)
    {
        out.kind = Kind::Tcp;

        out.srcPort = be16(l4);
        out.dstPort = be16(l4 + 2);
        out.tcpFlags = l4[13];
    }

    else if (out.proto == 17 && l4len >= 8)
    {
        out.kind = Kind::Udp;

        out.srcPort = be16(l4);
        out.dstPort = be16(l4 + 2);

        if (out.dstPort == 53 && l4len >= 8 + 12)
        {
            const uint8_t* dns = l4 + 8;

            bool isResponse = (dns[2] & 0x80) != 0;
            uint16_t questions = be16(dns + 4);

            if (!isResponse && questions >= 1)
            {
                out.dnsQuery = true;
                out.dnsName = parseDnsName(
                    dns,
                    l4len - 8,
                    12
                );
            }
        }
    }

    else if (out.proto == 1)
    {
        out.kind = Kind::Icmp;
    }

    return true;
}

inline std::string tcpFlagsToString(uint8_t f)
{
    std::string s;

    if (f & 0x02) s += "SYN ";
    if (f & 0x10) s += "ACK ";
    if (f & 0x01) s += "FIN ";
    if (f & 0x04) s += "RST ";
    if (f & 0x08) s += "PSH ";

    if (!s.empty())
        s.pop_back();

    return s;
}

inline std::string describe(const Parsed& p)
{
    switch (p.kind)
    {
        case Kind::Arp:

            if (p.arpOp == 1)
            {
                return "ARP who has " +
                       p.arpTargetIp +
                       "? tell " +
                       p.arpSenderIp +
                       " (" +
                       p.arpSenderMac +
                       ")";
            }

            return "ARP " +
                   p.arpSenderIp +
                   " is at " +
                   p.arpSenderMac;

        case Kind::Tcp:

            return "TCP " +
                   p.srcIp + ":" +
                   std::to_string(p.srcPort) +
                   " -> " +
                   p.dstIp + ":" +
                   std::to_string(p.dstPort) +
                   " [" +
                   tcpFlagsToString(p.tcpFlags) +
                   "]";

        case Kind::Udp:
        {
            std::string s =
                "UDP " +
                p.srcIp + ":" +
                std::to_string(p.srcPort) +
                " -> " +
                p.dstIp + ":" +
                std::to_string(p.dstPort);

            if (p.dnsQuery)
                s += " DNS query " + p.dnsName;

            return s;
        }

        case Kind::Icmp:

            return "ICMP " +
                   p.srcIp +
                   " -> " +
                   p.dstIp;

        case Kind::OtherIp:

            return "IP " +
                   p.srcIp +
                   " -> " +
                   p.dstIp +
                   " (protocol " +
                   std::to_string(p.proto) +
                   ")";

        default:
        {
            char type[8];

            std::snprintf(
                type,
                sizeof type,
                "%04x",
                p.etherType
            );

            return std::string("other frame, type 0x") +
                   type +
                   ", " +
                   std::to_string(p.length) +
                   " bytes";
        }
    }
}