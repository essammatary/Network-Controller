import subprocess
import scapy.all as scapy
from scapy.layers.http import HTTPRequest
import netifaces
from datetime import datetime

class NetworkManager:
    def __init__(self, interface='eth1', gateway_ip='192.168.1.1'):
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.authorized_macs = set()
        
    def scan_network(self, ip_range='192.168.1.0/24'):
        """ARP scan to discover devices"""
        arp_request = scapy.ARP(pdst=ip_range)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
        
        clients = []
        for element in answered_list:
            clients.append({
                'ip': element[1].psrc,
                'mac': element[1].hwsrc,
                'vendor': self._get_vendor(element[1].hwsrc)
            })
        return clients
    
    def kick_user(self, mac_address, method='iptables'):
        """
        Methods: 'iptables' (Linux), 'dhcp' (release lease), 'arp' (poison - use carefully)
        """
        if method == 'iptables':
            cmd = f"iptables -A INPUT -m mac --mac-source {mac_address} -j DROP"
            cmd2 = f"iptables -A FORWARD -m mac --mac-source {mac_address} -j DROP"
            subprocess.run(cmd.split(), check=True)
            subprocess.run(cmd2.split(), check=True)
            
            cmd3 = (
                "iptables -I FORWARD -m mac --mac-source "
                f"{mac_address} -j REJECT --reject-with icmp-port-unreachable"
            )
            subprocess.run(cmd3.split(), check=True)
        elif method == 'dhcp':
            # Placeholder for DHCP-based blocking
            pass
            
        return True
    
    def allow_user(self, mac_address):
        """Remove blocks and authorize"""
        cmd = f"iptables -D INPUT -m mac --mac-source {mac_address} -j DROP"
        cmd2 = f"iptables -D FORWARD -m mac --mac-source {mac_address} -j DROP"
        subprocess.run(cmd.split(), capture_output=True)
        subprocess.run(cmd2.split(), capture_output=True)
        self.authorized_macs.add(mac_address)
        
    def monitor_traffic(self, callback):
        """Start packet sniffer for HTTP/HTTPS analysis"""
        def packet_handler(packet):
            if packet.haslayer(HTTPRequest):
                ip = packet[scapy.IP].src
                host = packet[HTTPRequest].Host.decode() if packet[HTTPRequest].Host else ""
                path = packet[HTTPRequest].Path.decode() if packet[HTTPRequest].Path else ""
                
                callback({
                    'src_ip': ip,
                    'domain': host,
                    'url': f"{host}{path}",
                    'method': packet[HTTPRequest].Method.decode(),
                    'timestamp': datetime.now()
                })
        
        scapy.sniff(
            iface=self.interface,
            store=False,
            prn=packet_handler,
            filter="tcp port 80 or tcp port 443"
        )
    
    def _get_vendor(self, mac):
        """Get vendor from MAC OUI (simplified)"""
        return "Unknown"

# Global instance to be used by other modules
network_manager = NetworkManager()
