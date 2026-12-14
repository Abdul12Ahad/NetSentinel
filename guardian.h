#pragma once

#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "packet.h"

enum class Severity 
{
    Info,
    Medium,
    High
};

struct Config 
{
    double learnSeconds = 20.0;
    double alertCooldown = 60.0;

    double scanWindow = 10.0;
    size_t scanThreshold = 15;

    size_t dnsLabelMin = 25;
    double dnsEntropyMin = 3.5;
    size_t dnsNameMax = 100;
};

struct Alert 
{
    double ts;
    Severity severity;
    std::string type;
    std::string message;
};

struct Device 
{
    std::string mac;
    std::string ip;

    double firstSeen = 0;
    double lastSeen = 0;

    unsigned long long packets = 0;
};


class Guardian {
public:
    explicit Guardian(
        Config cfg = Config(),
        const std::string& logPath = "guardian_alerts.log"
    )
        : cfg_(cfg), log_(logPath, std::ios::app) {}

    void onPacket(const Parsed& p, double ts) {
        if (startTs_ < 0)
            startTs_ = ts;

        total_++;

        kindCount_[static_cast<int>(p.kind)]++;

        trackDevice(p, ts);

        if (p.kind == Kind::Arp)
            checkArp(p, ts); 
    }

    const std::vector<Alert>& alerts() const {
        return alerts_;
    }

    const std::map<std::string, Device>& devices() const {
        return devices_;
    }

    void printSummary() const {
        std::printf("\n=== LAN Guardian summary ===\n");

        std::printf(
            "Packets: %llu  (ARP %llu, TCP %llu, UDP %llu, ICMP %llu, other IP %llu, non-IP %llu)\n",
            total_,
            count(Kind::Arp),
            count(Kind::Tcp),
            count(Kind::Udp),
            count(Kind::Icmp),
            count(Kind::OtherIp),
            count(Kind::Other)
        );

        std::printf("Devices seen: %zu\n", devices_.size());

        for (const auto& entry : devices_) {
            const Device& d = entry.second;

            std::printf(
                "  %s  %-15s  %llu packets\n",
                d.mac.c_str(),
                d.ip.empty() ? "-" : d.ip.c_str(),
                d.packets
            );
        }

        std::printf("Alerts: %zu\n", alerts_.size());

        for (const Alert& a : alerts_) {
            std::printf(
                "  %s  %-6s  %s: %s\n",
                formatTime(a.ts, false).c_str(),
                label(a.severity),
                a.type.c_str(),
                a.message.c_str()
            );
        }
    }


private:

    void trackDevice(const Parsed& p, double ts) {

        if (p.srcMac.empty())
            return;

        auto it = devices_.find(p.srcMac);

        bool isNew = (it == devices_.end());

        Device& d = devices_[p.srcMac];

        if (isNew) {
            d.mac = p.srcMac;
            d.firstSeen = ts;
        }

        d.lastSeen = ts;
        d.packets++;

        const std::string& ip =
            (p.kind == Kind::Arp) ? p.arpSenderIp : p.srcIp;

        auto claimed = arpTable_.find(ip);

        bool stolen = (
            claimed != arpTable_.end() &&
            claimed->second != p.srcMac
        );

        if (!ip.empty() &&
            ip != "0.0.0.0" &&
            isPrivateIp(ip) &&
            !stolen) {

            d.ip = ip;
        }

        if (isNew && ts - startTs_ >= cfg_.learnSeconds) {

            std::string msg =
                d.mac +
                (d.ip.empty() ? "" : " (" + d.ip + ")") +
                " joined the network";

            if (isRandomisedMac(d.mac)) {
                msg += " [randomised MAC: phones do this for privacy]";
            }

            raise(
                Severity::Info,
                "New device",
                msg,
                ts
            );
        }
    }

    // ================= Stage 5: ARP spoofing =================

void checkArp(const Parsed& p, double ts) {

    if (p.arpSenderIp == "0.0.0.0")
        return;  // Ignore ARP probes

    auto it = arpTable_.find(p.arpSenderIp);

    if (it == arpTable_.end()) {

        arpTable_[p.arpSenderIp] = p.arpSenderMac;

        return;
    }

    if (it->second == p.arpSenderMac)
        return;  // Same MAC: no problem

    std::string oldMac = it->second;

    if (cooldownOk("arp:" + p.arpSenderIp, ts)) {

        raise(
            Severity::High,
            "ARP spoofing",
            p.arpSenderIp + " was at " +
            oldMac + " but " +
            p.arpSenderMac + " now claims it",
            ts
        );
    }
}

    // ================= helpers =================

    bool cooldownOk(const std::string& key, double ts) {
        auto it = lastAlert_.find(key);

        if (it != lastAlert_.end() &&
            ts - it->second < cfg_.alertCooldown) {
            return false;
        }

        lastAlert_[key] = ts;
        return true;
    }

    void raise(
        Severity sev,
        const std::string& type,
        const std::string& msg,
        double ts
    ) {
        alerts_.push_back({ts, sev, type, msg});

        const char* color =
            sev == Severity::High ? "\x1b[91m" :
            sev == Severity::Medium ? "\x1b[93m" :
            "\x1b[96m";

        std::printf(
            "%s[%s] %-6s %s: %s\x1b[0m\n",
            color,
            formatTime(ts, false).c_str(),
            label(sev),
            type.c_str(),
            msg.c_str()
        );

        std::fflush(stdout);

        if (log_) {
            log_ << formatTime(ts, true)
                 << " | " << label(sev)
                 << " | " << type
                 << " | " << msg
                 << "\n" << std::flush;
        }
    }

    static const char* label(Severity s) {
        return s == Severity::High ? "HIGH" :
               s == Severity::Medium ? "MEDIUM" :
               "INFO";
    }

    static std::string formatTime(double ts, bool withDate) {
        time_t t = static_cast<time_t>(ts);

        tm tmv{};

#ifdef _WIN32
        localtime_s(&tmv, &t);
#else
        localtime_r(&t, &tmv);
#endif

        char buf[32];

        std::strftime(
            buf,
            sizeof buf,
            withDate ? "%Y-%m-%d %H:%M:%S" : "%H:%M:%S",
            &tmv
        );

        return buf;
    }

    static bool isPrivateIp(const std::string& ip) {
        int a = 0, b = 0, c = 0, d = 0;

        if (std::sscanf(
                ip.c_str(),
                "%d.%d.%d.%d",
                &a, &b, &c, &d
            ) != 4) {
            return false;
        }

        return a == 10 ||
               (a == 172 && b >= 16 && b <= 31) ||
               (a == 192 && b == 168) ||
               (a == 169 && b == 254);
    }

    // Check the locally administered bit in the first MAC byte.
    static bool isRandomisedMac(const std::string& mac) {
        unsigned int first = 0;

        std::sscanf(mac.c_str(), "%2x", &first);

        return (first & 0x02) != 0;
    }

    unsigned long long count(Kind k) const {
        return kindCount_[static_cast<int>(k)];
    }

    // ================= data remembered by Guardian =================

    Config cfg_;

    std::ofstream log_;

    double startTs_ = -1;

    unsigned long long total_ = 0;

    unsigned long long kindCount_[6] = {
        0, 0, 0, 0, 0, 0
    };

    std::map<std::string, Device> devices_;

    std::map<std::string, std::string> arpTable_;

    std::map<std::string, double> lastAlert_;

    std::vector<Alert> alerts_;
};