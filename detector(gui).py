#!/usr/bin/env python3
import time
import threading
import queue
from collections import defaultdict

import tkinter as tk
from tkinter import ttk, scrolledtext
import tkinter.font as tkfont

from scapy.all import (
    sniff, ARP, Ether,
    srp, conf,
    get_if_addr, get_if_hwaddr
)


INTERFACE = "eth0"
conf.iface = "eth0"
LOCAL_IP = get_if_addr("eth0")
LOCAL_MAC = get_if_hwaddr("eth0")

REQUEST_TIMEOUT = 8
SCAN_INTERVAL = 15



log_queue = queue.Queue()
device_queue = queue.Queue()
ALERT_COUNT = 0
PAUSED = False
STOP_EVENT = threading.Event()


def gui_log(msg, is_alert=False):
    global ALERT_COUNT
    if is_alert:
        ALERT_COUNT += 1
    log_queue.put((msg, is_alert, ALERT_COUNT))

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
                device_queue.put((ip, mac))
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
    global PAUSED

    if PAUSED or STOP_EVENT.is_set():
        return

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
            gui_log(f"[ALERT] Header mismatch for {sender_ip}", True)

        if monitor.is_unsolicited(sender_ip):
            key = f"unsolicited:{sender_ip}:{sender_mac}"
            if key not in monitor.alerted:
                monitor.alerted.add(key)
                gui_log(f"[ALERT] Unsolicited ARP reply from {sender_ip} ({sender_mac})", True)

        result = monitor.learn_mapping(sender_ip, sender_mac)
        if result:
            _, ip, old, new = result
            gui_log(f"[ALERT] MAC change detected for {ip} | Old: {old} -> New: {new}", True)

def active_scan():
    while not STOP_EVENT.is_set():
        try:
            subnet = ".".join(LOCAL_IP.split(".")[:3]) + ".0/24"
            gui_log(f"[SCAN] Starting active scan on {subnet}")

            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            answered, _ = srp(packet, timeout=2, verbose=False)

            for _, recv in answered:
                ip = recv[ARP].psrc
                mac = recv[ARP].hwsrc
                gui_log(f"[SCAN] Discovered {ip} -> {mac}")
                device_queue.put((ip, mac))
                result = monitor.learn_mapping(ip, mac)
                if result:
                    _, ip, old, new = result
                    gui_log(f"[SCAN ALERT] MAC change caught during scan for {ip} | {old} -> {new}", True)

            # MITM check
            suspicious = monitor.detect_mitm()
            if suspicious:
                for mac, ips in suspicious:
                    gui_log(f"[ALERT] MITM detected: MAC {mac} claiming IPs {ips}", True)

            gui_log(f"[SCAN] Scan complete. Next scan in {SCAN_INTERVAL}s")
            monitor.cleanup_requests()

        except Exception as e:
            gui_log(f"[SCAN ERROR] {e}", True)

        for _ in range(SCAN_INTERVAL):
            if STOP_EVENT.is_set():
                return
            time.sleep(1)


class ARPApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ARP Detector")
        self.geometry("950x600")
        self.configure(bg="#EAF4FF")  

        try:
            self.roboto_title = tkfont.Font(family="Roboto", size=26, weight="bold")
            self.roboto = tkfont.Font(family="Roboto", size=11)
            self.roboto_small = tkfont.Font(family="Roboto", size=10)
        except Exception:
            self.roboto_title = tkfont.Font(size=26, weight="bold")
            self.roboto = tkfont.Font(size=11)
            self.roboto_small = tkfont.Font(size=10)

        self.start_frame = tk.Frame(self, bg="#EAF4FF")
        self.main_frame = tk.Frame(self, bg="#EAF4FF")

        self.create_start_page()
        self.create_main_page()

        self.start_frame.pack(fill="both", expand=True)

        self.after(200, self.process_queues)

    # -------- Start Page --------
    def create_start_page(self):
        tk.Label(self.start_frame, text="ARP DETECTOR", font=self.roboto_title, bg="#EAF4FF").pack(pady=60)

        info = f"Interface: {INTERFACE}\nLocal IP: {LOCAL_IP}"
        tk.Label(self.start_frame, text=info, font=self.roboto, bg="#EAF4FF").pack(pady=10)

        start_btn = tk.Button(self.start_frame, text="Start Monitoring", font=self.roboto,
                              bg="#FFF4B8", activebackground="#FFE98A",
                              command=self.start_detection, padx=20, pady=10)
        start_btn.pack(pady=30)

    # -------- Main Page --------
    def create_main_page(self):
        topbar = tk.Frame(self.main_frame, bg="#EAF4FF")
        topbar.pack(fill="x", pady=5)

        self.alert_label = tk.Label(topbar, text="Total Alerts: 0", font=self.roboto, bg="#EAF4FF")
        self.alert_label.pack(side="left", padx=10)

        tk.Button(topbar, text="Pause", font=self.roboto_small, bg="#FFF4B8",
                  command=self.pause).pack(side="right", padx=5)
        tk.Button(topbar, text="Terminate", font=self.roboto_small, bg="#FFB8B8",
                  command=self.terminate).pack(side="right", padx=5)

        container = tk.Frame(self.main_frame, bg="#EAF4FF")
        container.pack(fill="both", expand=True, padx=10, pady=10)

        # Devices panel
        device_frame = tk.LabelFrame(container, text="Detected Devices", font=self.roboto, bg="#F6FBFF")
        device_frame.pack(side="left", fill="both", expand=True, padx=5, pady=5)

        self.device_list = ttk.Treeview(device_frame, columns=("IP", "MAC"), show="headings")
        self.device_list.heading("IP", text="IP Address")
        self.device_list.heading("MAC", text="MAC Address")
        self.device_list.pack(fill="both", expand=True, padx=5, pady=5)

        # Logs panel
        log_frame = tk.LabelFrame(container, text="Security Logs", font=self.roboto, bg="#F6FBFF")
        log_frame.pack(side="right", fill="both", expand=True, padx=5, pady=5)

        self.log_box = scrolledtext.ScrolledText(log_frame, font=self.roboto_small, state="disabled")
        self.log_box.pack(fill="both", expand=True, padx=5, pady=5)

    # -------- Controls --------
    def start_detection(self):
        self.start_frame.pack_forget()
        self.main_frame.pack(fill="both", expand=True)

        threading.Thread(target=self.start_sniffing, daemon=True).start()
        threading.Thread(target=active_scan, daemon=True).start()

        gui_log("=== ARP Detection System Started ===")
        gui_log(f"Interface: {INTERFACE}")
        gui_log(f"Local IP: {LOCAL_IP}")

    def start_sniffing(self):
        sniff(iface=INTERFACE, filter="arp", prn=handle_packet, store=False, stop_filter=lambda x: STOP_EVENT.is_set())

    def pause(self):
        global PAUSED
        PAUSED = not PAUSED
        state = "PAUSED" if PAUSED else "RESUMED"
        gui_log(f"[SYSTEM] Monitoring {state}")

    def terminate(self):
        STOP_EVENT.set()
        gui_log("[SYSTEM] Terminating...")
        self.after(500, self.destroy)

    def process_queues(self):
        while not log_queue.empty():
            msg, is_alert, count = log_queue.get()
            self.log_box.configure(state="normal")
            if is_alert:
                self.log_box.insert(tk.END, msg + "\n", "alert")
            else:
                self.log_box.insert(tk.END, msg + "\n")
            self.log_box.configure(state="disabled")
            self.log_box.yview(tk.END)
            self.alert_label.config(text=f"Total Alerts: {count}")

        
        while not device_queue.empty():
            ip, mac = device_queue.get()
            exists = False
            for row in self.device_list.get_children():
                if self.device_list.item(row)["values"][0] == ip:
                    self.device_list.item(row, values=(ip, mac))
                    exists = True
                    break
            if not exists:
                self.device_list.insert("", tk.END, values=(ip, mac))

        self.log_box.tag_config("alert", foreground="red")
        self.after(200, self.process_queues)



if __name__ == "__main__":
    app = ARPApp()
    app.mainloop()
