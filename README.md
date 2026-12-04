NetSentinel

A lightweight network packet sniffer and analyzer built from scratch using C++ and Npcap.

NetSentinel is a C++-based network monitoring project designed to capture and analyze live network traffic. The goal is to understand how network communication works at the packet level and gradually build a tool that can identify unusual network activity.

The project is being developed step by step, starting with basic packet capture and progressing towards packet analysis and lightweight intrusion detection.

Current Features

Network Interface Discovery – Detects and lists available network interfaces.

Interface Selection – Allows the user to choose which network adapter to monitor.

Live Packet Capture – Captures network packets using the Npcap library.

Packet Size Monitoring – Displays the captured length of each packet.

Controlled Capture – Captures a specified number of packets before stopping.

Tech Stack

Language: C++

Packet Capture: Npcap

Platform: Windows

Compiler: Microsoft Visual C++ (MSVC)

Libraries: Npcap SDK, Windows API

Project Structure

NetSentinel/
│
├── main.cpp          # Main packet capture implementation
├── guardian.h        # Project header
├── packet.h          # Packet-related header
├── build.bat         # Build script
├── README.md         # Project documentation
└── .gitignore        # Ignored build files

Requirements

Before building NetSentinel, make sure you have:

Windows operating system.

Microsoft Visual C++ compiler (MSVC).

Npcap installed.

Npcap SDK downloaded and extracted.

Building the Project

Clone the repository:

git clone https://github.com/YOUR_USERNAME/NetSentinel.git

Open the project directory.

Configure the Npcap SDK include and library paths in build.bat according to your local installation.

Open a Developer Command Prompt for Visual Studio with the appropriate compiler architecture.

Build the project:

build.bat

Running NetSentinel

Run the compiled executable:

guardian.exe

The program lists the available network interfaces. Select an adapter by passing its corresponding number:

guardian.exe 1

NetSentinel will then begin capturing packets on the selected interface and display their captured sizes.

Note: Run the terminal with the permissions required by your Npcap installation. The adapter number depends on the interfaces available on your machine.

Development Roadmap

NetSentinel is a work in progress. Planned improvements include:

Decode Ethernet frame headers.

Extract IPv4 packet information.

Identify TCP and UDP packets.

Display source and destination IP addresses.

Display source and destination ports.

Identify DNS traffic.

Add packet filtering.

Detect unusual network activity.

Develop lightweight intrusion detection capabilities.

Improve packet statistics and reporting.

Project Goal

The long-term goal of NetSentinel is to become a lightweight network analysis tool that helps users understand network traffic, inspect packet-level communication, and recognize potentially suspicious activity.

Rather than relying on a prebuilt packet analyzer, this project focuses on learning and implementing the underlying concepts from scratch.

Disclaimer

NetSentinel is developed for educational and research purposes. Only capture and analyze traffic on networks and devices you own or have explicit permission to monitor.

Author

Developed as a C++ networking and cybersecurity learning project.