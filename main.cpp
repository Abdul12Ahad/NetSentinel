#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <WinSock2.h>
#include <Windows.h>
#endif
#include <pcap.h>
#include <cstdio>
#include <cstdlib>

#include "packet.h"

#include<iostream>
using namespace std;

static void onPacket(u_char* user, const pcap_pkthdr* header, const u_char* bytes)
{
    (void)user;
    Parsed p;
    if (!parsePacket(bytes, header->caplen, p)) 
        return; 
    printf("%s\n", describe(p).c_str());
}

int main(int argc, char** argv)
{
    char err[PCAP_ERRBUF_SIZE];
    pcap_if_t* devs = nullptr;

    if(pcap_findalldevs(&devs, err)==-1)
    {
        fprintf(stderr, "Cannot list adapters: %s\n", err);

        return 1;
    }

    if(argc < 2)
    {
        int i = 1;

        for(pcap_if_t* d = devs; d; d = d->next, ++i)
        {
            printf("%d. %s\n %s\n", i, d->name, d->description ? d->description : "(no description)");
        }

        printf(
            "\n Run again with a number, "
            "for example : guardian.exe 2\n"
        );

        pcap_freealldevs(devs);
        return 0;
    }

    int number = atoi(argv[1]);

    pcap_if_t* chosen = devs;

    for(int i = 1; chosen && i < number; ++i)
    {
        chosen = chosen->next;
    }

    if(!chosen)
    {
        fprintf(
            stderr,
            "There is no adapter number %s.\n",
            argv[1]
        );

        pcap_freealldevs(devs);

        return 1;
    }

    pcap_t* handle = pcap_open_live(
        chosen->name,
        65535,
        1,
        100,
        err
    );

    pcap_freealldevs(devs);

    if(!handle)
    {
        fprintf(stderr, "Cannot open the adapter: %s\n",
        err
        );

        return 1;
    }

    int result = pcap_loop(
        handle,
        200,
        onPacket,
        nullptr
    );

    if(result == PCAP_ERROR)
    {
        fprintf(
            stderr,
            "Packet capture failed : %s\n",
            pcap_geterr(handle)
        );
    }

    pcap_close(handle);

    return result == PCAP_ERROR ? 1 : 0;
}