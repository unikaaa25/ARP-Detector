#!/usr/bin/env python3

import time
import threading
from collections import defaultdict
from scapy.all import (
    sniff, ARP, Ether,
    srp, conf,
    get_if_addr, get_if_hwaddr
)



INTERFACE = "eth0"
conf.iface="eth0"
LOCAL_IP = get_if_addr("eth0")
LOCAL_MAC = get_if_hwaddr("eth0")

REQUEST_TIMEOUT = 8
SCAN_INTERVAL = 15



class ARPMonitor:

    def __init__(self):
        self.ip_mac = {}
        self.mac_ip = defaultdict(set)
        self.pending_requests = {}
        self.alerted = set()
        self.lock = threading.Lock()

    def learn_mapping(self, ip, mac):
        with self.lock:
            if ip in self.ip_mac:

                if self.ip_mac[ip] != mac:
                    old = self.ip_mac[ip]
                    self.ip_mac[ip] = mac
                    self.mac_ip[mac].add(ip)
                    return ("MAC_CHANGE", ip, old, mac)

            else:
                self.ip_mac[ip] = mac
                self.mac_ip[mac].add(ip)

        return None


    def record_request(self, target_ip):
        with self.lock:
            self.pending_requests[target_ip] = time.time()

    def is_unsolicited(self, sender_ip):
        with self.lock:
            if sender_ip not in self.pending_requests:
                return True

            if time.time() - self.pending_requests[sender_ip] > REQUEST_TIMEOUT:
                return True

        return False

    def cleanup_requests(self):
        with self.lock:
            now = time.time()
            expired = [
                ip for ip, ts in self.pending_requests.items()
                if now - ts > REQUEST_TIMEOUT
            ]
            for ip in expired:
                del self.pending_requests[ip]

    

    def detect_mitm(self):
        with self.lock:
            suspicious = []
            for mac, ips in self.mac_ip.items():
                if len(ips) > 1:
                    suspicious.append((mac, list(ips)))
            return suspicious


monitor = ARPMonitor()


def handle_packet(pkt):

    if ARP not in pkt:
        return

    if pkt[ARP].op == 1:
        monitor.record_request(pkt[ARP].pdst)

    elif pkt[ARP].op == 2:
        sender_ip = pkt[ARP].psrc
        sender_mac = pkt[ARP].hwsrc

        if sender_ip == LOCAL_IP:
            return

        if Ether in pkt and pkt[Ether].src != sender_mac:
            print(f"[ALERT] Header mismatch for {sender_ip}")

        if monitor.is_unsolicited(sender_ip):
            key = f"unsolicited:{sender_ip}:{sender_mac}"
            if key not in monitor.alerted:
                monitor.alerted.add(key)
                print(f"[ALERT] Unsolicited ARP reply from {sender_ip} ({sender_mac})")


        result = monitor.learn_mapping(sender_ip, sender_mac)
        if result:
            _, ip, old, new = result
            print(f"[ALERT] MAC change detected for {ip}")
            print(f"        Old: {old}")
            print(f"        New: {new}")


def active_scan():
    while True:
        try:
            subnet = ".".join(LOCAL_IP.split(".")[:3]) + ".0/24"
            print(f"\n[SCAN] Starting active scan on {subnet}")
            
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            answered, _ = srp(packet, timeout=2, verbose=False)

            for _, recv in answered:
                ip = recv[ARP].psrc
                mac = recv[ARP].hwsrc
                print(f"[SCAN] Discovered {ip} -> {mac}")
                result = monitor.learn_mapping(ip, mac)
                if result:
                    _, ip, old, new = result
                    print(f"[SCAN ALERT] MAC change caught during scan for {ip}")
                    print(f"             Old: {old}")
                    print(f"             New: {new}")

            print(f"[SCAN] Scan complete. Next scan in {SCAN_INTERVAL}s")
            monitor.cleanup_requests()

        except Exception as e:
            print(f"[SCAN ERROR] {e}")

        time.sleep(SCAN_INTERVAL)

def main():
    print("=== ARP Detection System Started ==")
    print(f"Interface: {INTERFACE}")
    print(f"Local IP: {LOCAL_IP}")
    print("-------------------------------------")

    scan_thread = threading.Thread(target=active_scan, daemon=True)
    scan_thread.start()

    sniff(
        iface=INTERFACE,
        filter="arp",
        prn=handle_packet,
        store=False
    )

if __name__ == "__main__":
    main()
