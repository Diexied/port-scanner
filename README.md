Python Port Scanner

A multithreaded TCP port scanner built with Python. It identifies open ports, probes common services, retrieves server banners, and collects HTTPS/TLS information.

Features

* TCP Port Scanning – Checks whether ports on a target host are open.
* Custom Port Ranges – Allows users to specify the starting and ending ports.
* Multithreading – Uses ThreadPoolExecutor for concurrent scanning.
* Service Detection – Identifies conventional service names associated with port numbers.
* HTTP Probing – Sends HTTP requests and retrieves server responses.
* HTTPS Probing – Establishes TLS connections and retrieves HTTPS responses.
* Banner Grabbing – Captures server banners from services that send data without requiring an initial request.
* SSH Detection – Recognizes SSH server banners.
* TLS Information – Retrieves TLS version and cipher suite details.
* Certificate Extraction – Extracts certificate subject, issuer, and validity dates.

Technologies Used

* Python
* Socket Programming
* SSL/TLS
* IP Address Validation (ipaddress)
* Concurrent Execution (ThreadPoolExecutor)

Requirements

* Python 3
* No external Python packages required.

Usage

1. Clone the repository:

git clone https://github.com/Diexied/port-scanner.git

2. Navigate to the project directory:

cd port-scanner

3. Run the scanner:

python3 scanner.py

4. Enter the requested information:
    * Target IP address
    * Starting port
    * Ending port
5. The scanner checks the specified TCP port range and displays information about open ports.


## Example

```text
Enter target IP: 127.0.0.1
Enter start port: 8443
Enter end port: 8443

[+] Port 8443 is OPEN
    Protocol      : HTTPS
    Status        : HTTP/1.0 200 OK
    Service       : HTTP
    Server        : SimpleHTTP/0.6 Python/3.14.6
    TLS Version   : TLSv1.3
```

*Example from a local HTTPS test server.*


Limitations

* Scans TCP ports only; UDP scanning is not supported.
* Banner grabbing depends on whether a service sends an initial response.
* Service names are based on conventional port mappings and do not guarantee the actual application running on a port.
* HTTPS certificate information is extracted, but certificate trust and hostname validation are not performed.
* Protocol probing is limited to the services and ports handled by the current implementation.

Future Improvements

* UDP scanning
* Improved service identification
* Command-line argument support
* Exporting scan results
* Graphical user interface (GUI)
* Operating system fingerprinting

Disclaimer

This tool is intended for educational purposes and authorized security testing only. Scan only systems you own or have explicit permission to test.