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

def http_probe(sock, host):
    try:
        request = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )

        sock.sendall(request.encode())

        data = sock.recv(1024)

        return data

    except (socket.timeout, ConnectionResetError, OSError):
        return "No HTTP response"

def parse_http_response(data):
    text = data.decode(errors="replace")

    lines = text.splitlines()

    status = lines[0] if lines else "Unknown"

    server = "Unknown"

    for line in lines:
        if line.lower().startswith("server:"):
            server = line.split(":", 1)[1].strip()
            break

    return status, server

def scan_port(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)

    result = sock.connect_ex((host, port))
    if result == 0:
        data = http_probe(sock, host)

        status, server = parse_http_response(data)

        sock.close()

        return port, status, server

ports = range(start_port, end_port + 1)

with ThreadPoolExecutor(max_workers=100) as executor:
    results = executor.map(scan_port, ports)

for result in results:
    if result is not None:
        port, status, server = result

        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "Unknown"

        print(f"Port {port} is OPEN")
        print(f"Status: {status}")
        print(f"Server: {server}")