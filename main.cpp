#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <windows.h>
#endif

#include <pcap.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "guardian.h"
#include "packet.h"

static pcap_t* g_handle = nullptr;

static void onCtrlC(int) {
    if (g_handle) {
        pcap_breakloop(g_handle);
    }
}

struct Context {
    Guardian* guardian;
    bool verbose;
};

static void onPacket(
    u_char* user,
    const pcap_pkthdr* header,
    const u_char* bytes
) {
    Context* ctx = reinterpret_cast<Context*>(user);

    double ts =
        static_cast<double>(header->ts.tv_sec) +
        static_cast<double>(header->ts.tv_usec) / 1e6;

    Parsed p;

    if (!parsePacket(bytes, header->caplen, p)) {
        return;
    }

    if (ctx->verbose) {
        std::printf("%s\n", describe(p).c_str());
    }

    ctx->guardian->onPacket(p, ts);
}

static int listDevices() {
    pcap_if_t* devs = nullptr;
    char err[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&devs, err) == -1) {
        std::fprintf(
            stderr,
            "Cannot list adapters: %s\n",
            err
        );

        return 1;
    }

    int i = 1;

    for (pcap_if_t* d = devs; d; d = d->next, ++i) {
        std::printf(
            "%d. %s\n   %s\n",
            i,
            d->name,
            d->description ? d->description : "(no description)"
        );
    }

    pcap_freealldevs(devs);

    return 0;
}

static pcap_t* openLive(int number) {
    if (number < 1) {
        std::fprintf(stderr, "Invalid adapter number.\n");
        return nullptr;
    }

    pcap_if_t* devs = nullptr;
    char err[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&devs, err) == -1) {
        std::fprintf(
            stderr,
            "Cannot list adapters: %s\n",
            err
        );

        return nullptr;
    }

    pcap_if_t* d = devs;

    for (int i = 1; d && i < number; ++i) {
        d = d->next;
    }

    if (!d) {
        std::fprintf(
            stderr,
            "No adapter number %d. Run: guardian list\n",
            number
        );

        pcap_freealldevs(devs);

        return nullptr;
    }

    std::printf(
        "Listening on: %s\n",
        d->description ? d->description : d->name
    );

    pcap_t* h = pcap_open_live(
        d->name,
        65535,
        1,
        100,
        err
    );

    // If that fails, try normal mode.
    if (!h) {
        h = pcap_open_live(
            d->name,
            65535,
            0,
            100,
            err
        );
    }

    pcap_freealldevs(devs);

    if (!h) {
        std::fprintf(
            stderr,
            "Cannot open adapter: %s\n"
            "(Try running the terminal as Administrator.)\n",
            err
        );
    }

    return h;
}

static void usage() {
    std::printf(
        "LAN Guardian\n"
        "  guardian list\n"
        "  guardian live <adapter number> [--learn SECONDS] [--verbose]\n"
        "  guardian file <capture.pcap> [--learn SECONDS] [--verbose]\n"
    );
}

int main(int argc, char** argv) {

#ifdef _WIN32
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);

    DWORD consoleMode = 0;

    if (GetConsoleMode(out, &consoleMode)) {
        SetConsoleMode(
            out,
            consoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        );
    }
#endif

    if (argc < 2) {
        usage();
        return 1;
    }

    std::string mode = argv[1];

    if (mode == "list") {
        return listDevices();
    }

    if (argc < 3 || (mode != "live" && mode != "file")) {
        usage();
        return 1;
    }

    Config cfg;

    bool verbose = false;

    for (int i = 3; i < argc; i++) {

        if (std::strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        }

        else if (
            std::strcmp(argv[i], "--learn") == 0 &&
            i + 1 < argc
        ) {
            cfg.learnSeconds = std::atof(argv[++i]);

            if (cfg.learnSeconds < 0) {
                std::fprintf(
                    stderr,
                    "Learning time cannot be negative.\n"
                );

                return 1;
            }
        }
    }

    char err[PCAP_ERRBUF_SIZE];

    if (mode == "live") {
        g_handle = openLive(std::atoi(argv[2]));
    }

    else {
        g_handle = pcap_open_offline(argv[2], err);

        if (!g_handle) {
            std::fprintf(
                stderr,
                "Cannot open file: %s\n",
                err
            );
        }
    }

    if (!g_handle) {
        return 1;
    }

    if (pcap_datalink(g_handle) != DLT_EN10MB) {
        std::fprintf(
            stderr,
            "This source is not Ethernet-style; "
            "LAN Guardian cannot read it.\n"
        );

        pcap_close(g_handle);
        g_handle = nullptr;

        return 1;
    }

    Guardian guardian(cfg);

    Context ctx{
        &guardian,
        verbose
    };

    std::signal(SIGINT, onCtrlC);

    std::printf(
        "Learning the network for %.0f seconds "
        "(new devices in this time are not alerted). "
        "Ctrl+C to stop.\n",
        cfg.learnSeconds
    );

    pcap_loop(
        g_handle,
        0,
        onPacket,
        reinterpret_cast<u_char*>(&ctx)
    );

    pcap_close(g_handle);
    g_handle = nullptr;

    guardian.printSummary();

    return 0;
}
