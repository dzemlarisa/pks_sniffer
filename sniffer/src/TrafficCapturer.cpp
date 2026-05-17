#include "TrafficCapturer.hpp"
#include <stdexcept>
#include <iostream>

TrafficCapturer::TrafficCapturer(const char* device, std::atomic<bool>& running, StatisticsManager& stats)
    : keepRunning(running), analyzer(stats) {
    char errbuf[PCAP_ERRBUF_SIZE];
    const int PROMISCUOUS_MODE = 1;
    handle = pcap_open_live(device, BUFSIZ, PROMISCUOUS_MODE, 100, errbuf);
    
    if (!handle) {
        throw std::runtime_error("Failed to open device");
    }
}

TrafficCapturer::~TrafficCapturer() {
    if (handle) {
        pcap_close(handle);
    }
}

void TrafficCapturer::startCapture() {
    while (keepRunning) {
        pcap_dispatch(handle, 10, packetHandlerWrapper, (u_char*)this);
    }
}

void TrafficCapturer::stopCapture() {
    keepRunning = false;
    if (handle) {
        pcap_breakloop(handle);  
    }
}

void TrafficCapturer::packetHandlerWrapper(u_char* userData, const struct pcap_pkthdr* pkthdr, 
                                          const u_char* packet) {
    TrafficCapturer* capturer = reinterpret_cast<TrafficCapturer*>(userData);
    if (capturer->keepRunning) {
        capturer->analyzer.analyzePacket(pkthdr, packet);
    }
}