import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor

host = input("Enter target IP: ")

try:
    ipaddress.ip_address(host)
except ValueError:
    print("Please enter a valid IP address.")
    exit()

try:
    start_port = int(input("Enter start port: "))
    end_port = int(input("Enter end port: "))
except ValueError:
    print("please enter valid port number. ")
    exit()
if start_port > end_port:
    print("start port must be less than or equal to end port. ")
    exit()
if start_port < 1 or end_port > 65535:
    print("Ports must be between 1 and 65535.")
    exit()

def scan_port(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)

    result = sock.connect_ex((host, port))

    sock.close()

    if result == 0:
        return port


ports = range(start_port, end_port + 1)

with ThreadPoolExecutor(max_workers=100) as executor:
    results = executor.map(scan_port, ports)

for port in results:
    if port is not None:
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "Unknown"

        print(f"Port {port} is OPEN - Service: {service}")