import socket
import ipaddress
import ssl
import time
import os
import tempfile

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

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
    print("Please enter valid port number.")
    exit()

if start_port > end_port:
    print("Start port must be less than or equal to end port.")
    exit()

if start_port < 1 or end_port > 65535:
    print("Ports must be between 1 and 65535.")
    exit()

@dataclass
class ScanResult:
    port: int
    service: str
    protocol: str
    status: str
    server: str
    connect_time: float
    probe_time: float
    tls_version: str
    cipher: object
    certificate: object
    certificate_info: object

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
        return b""


def https_probe(sock, host):
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        secure_sock = context.wrap_socket(
            sock,
            server_hostname=host
        )

        tls_version = secure_sock.version()
        cipher = secure_sock.cipher()
        certificate = secure_sock.getpeercert(binary_form=True)

        request = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )

        secure_sock.sendall(request.encode())

        data = secure_sock.recv(1024)

        secure_sock.close()

        return data, tls_version, cipher, certificate

    except (
        ssl.SSLError,
        socket.timeout,
        ConnectionResetError,
        OSError
    ):
        return b"", "Unknown", None, None

def parse_certificate(certificate):
    if not certificate:
        return {
            "subject": "N/A",
            "issuer": "N/A",
            "valid_from": "N/A",
            "valid_until": "N/A"
        }

    temp_path = None

    try:
        pem_certificate = ssl.DER_cert_to_PEM_cert(certificate)

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".pem",
            delete=False
        ) as cert_file:
            cert_file.write(pem_certificate)
            temp_path = cert_file.name

        decoded = ssl._ssl._test_decode_cert(temp_path)

        subject = decoded.get("subject", "N/A")
        issuer = decoded.get("issuer", "N/A")
        valid_from = decoded.get("notBefore", "N/A")
        valid_until = decoded.get("notAfter", "N/A")

        return {
            "subject": subject,
            "issuer": issuer,
            "valid_from": valid_from,
            "valid_until": valid_until
        }

    except (ssl.SSLError, ValueError, OSError):
        return {
            "subject": "Unknown",
            "issuer": "Unknown",
            "valid_from": "Unknown",
            "valid_until": "Unknown"
        }

    finally:
        if temp_path:
            try:
                os.remove(temp_path)
            except OSError:
                pass

def ssh_probe(sock):
    try:
        data = sock.recv(1024)
        return data

    except (socket.timeout, ConnectionResetError, OSError):
        return b""

def banner_probe(sock):
    try:
        data = sock.recv(1024)
        return data

    except (socket.timeout, ConnectionResetError, OSError):
        return b""

def probe_service(port, sock, host):
    sock.settimeout(0.25)

    tls_version = "N/A"
    cipher = None
    certificate = None

    if port in (443, 8443):
        data, tls_version, cipher, certificate = https_probe(sock, host)
        protocol = "HTTPS"

    elif port in (80, 8000, 8080, 8888):
        data = http_probe(sock, host)
        protocol = "HTTP"

    elif port == 22:
        data = ssh_probe(sock)
        protocol = "SSH"

    else:
        data = banner_probe(sock)
        protocol = "Unknown"

    return data, protocol, tls_version, cipher, certificate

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


def detect_service(port, data):
    if data.startswith(b"HTTP/"):
        return "HTTP"

    try:
        service = socket.getservbyport(port, "tcp")
        return service
    except OSError:
        return "Unknown"

def detect_protocol(port, data):
    if not data:
        return "Unknown"

    if data.startswith(b"HTTP/"):
        if port in (443, 8443):
            return "HTTPS"
        return "HTTP"

    if data.startswith(b"SSH-"):
        return "SSH"

    if data.startswith(b"220 "):
        text = data.decode(errors="replace").upper()

        if "SMTP" in text:
            return "SMTP"

        if "FTP" in text:
            return "FTP"

        return "FTP/SMTP"

    return "Unknown"

def scan_port(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)

    start_time = time.perf_counter()

    result = sock.connect_ex((host, port))

    connect_time = (time.perf_counter() - start_time) * 1000

    if result == 0:

        probe_start = time.perf_counter()

        data, protocol, tls_version, cipher, certificate = probe_service( port, sock, host )

        probe_time = (time.perf_counter() - probe_start) * 1000

        status, server = parse_http_response(data)

        service = detect_service(port, data)

        detected_protocol = detect_protocol(port, data)

        if detected_protocol != "Unknown":
            protocol = detected_protocol

        certificate_info = parse_certificate(certificate)

        sock.close()

        return ScanResult(
    port=port,
    service=service,
    protocol=protocol,
    status=status,
    server=server,
    connect_time=connect_time,
    probe_time=probe_time,
    tls_version=tls_version,
    cipher=cipher,
    certificate=certificate,
    certificate_info=certificate_info
)

    sock.close()


ports = range(start_port, end_port + 1)

with ThreadPoolExecutor(max_workers=100) as executor:
    results = executor.map(scan_port, ports)


for result in results:
    if result is not None:
        print(f"\n[+] Port {result.port} is OPEN")
        print(f"    Protocol      : {result.protocol}")
        print(f"    Status        : {result.status}")
        print(f"    Service       : {result.service}")
        print(f"    Server        : {result.server}")
        print(f"    Connect Time  : {result.connect_time:.2f} ms")
        print(f"    Probe Time    : {result.probe_time:.2f} ms")
        print(f"    TLS Version   : {result.tls_version}")
        print(f"    Cipher        : {result.cipher}")
        print(f"    Certificate   : {result.certificate_info['subject']}")
        print(f"    Issuer        : {result.certificate_info['issuer']}")
        print(f"    Valid From    : {result.certificate_info['valid_from']}")
        print(f"    Valid Until   : {result.certificate_info['valid_until']}")