omni_tool.py

Single-file Python CLI featuring an ASCII banner, an interactive **40-tool numbered panel**, and direct command-line execution across **network, system, cryptography, encoding, and web/text utilities**—built strictly with the Python standard library.

## Highlights

- **Interactive 40-Tool Panel:** Displays all 40 tools (`01`–`40`) with names and descriptions in a two-column terminal panel upon launch (type `p` anytime to reprint the panel, `q` to quit).
- **Zero External Dependencies:** Runs out of the box with standard Python (`3.10+` recommended) on Windows, Linux, and WSL.
- **WSL2 Gateway Fallback:** Automatically resolves the real Windows host gateway IP (`192.168.1.1`, etc.) when WSL2 default routing points to a virtual NAT interface (`172.16.0.0/12`).
- **Dual Execution Modes:** Launch the interactive numbered menu (`python omni_tool.py`) or run any tool directly via CLI flags (`-t`, `-i`, `-e`).

## Tool Panel Catalog (`01`–`40`)

| ID | Tool Name | Description |
| :--- | :--- | :--- |
| `01` | **Gateway IP** | Detect connected gateway/modem IP (with WSL NAT fallback) |
| `02` | **Local IP & Host** | Display local IP address and system hostname |
| `03` | **Web Port Check** | Check reachability on ports `80`, `443`, `8080`, `8443` |
| `04` | **Custom Port Scan** | Scan a custom comma-separated list of TCP ports (`-e 80,443`) |
| `05` | **Common Ports** | Scan common network and management service ports |
| `06` | **Banner Grabbing** | Grab raw TCP or HTTP service banner (`-e <port>`) |
| `07` | **HTTP Headers** | Inspect HTTP/HTTPS status code and security headers |
| `08` | **TLS Certificate** | View SSL/TLS certificate subject and expiration (`notAfter`) |
| `09` | **DNS A Lookup** | Resolve domain name to IPv4/IPv6 addresses |
| `10` | **Reverse DNS** | Query PTR record / hostname for an IP address |
| `11` | **ARP Table** | Read local network ARP table |
| `12` | **Active Sockets** | Preview active network connections / socket entries |
| `13` | **Route Table** | Display local routing table |
| `14` | **TCP RTT Ping** | Measure TCP handshake latency (`ms`) to target port `80` |
| `15` | **Subnet /24 Scan** | Discover live hosts across the local `/24` subnet |
| `16` | **MAC & OUI** | Format MAC address and extract OUI vendor prefix |
| `17` | **System Info** | Show OS release, CPU architecture, and Python version |
| `18` | **Env Variables** | Filter key environment variables (`PATH`, `USER`, `HOME`, `WSL`, `PROXY`) |
| `19` | **Path & Mode** | Inspect file/directory permissions and byte size |
| `20` | **File SHA256** | Generate SHA-256 integrity hash for a file |
| `21` | **Text Hashes** | Generate `MD5`, `SHA1`, and `SHA256` hashes for text |
| `22` | **File Hashes** | Calculate `SHA256` and `MD5` hashes for a file |
| `23` | **Hash Verify** | Verify text against an expected SHA-256 (`text:hash`) |
| `24` | **Base64 Codec** | Base64 encode or decode (`dec:<value>` to decode) |
| `25` | **URL Codec** | URL percent-encode or decode (`dec:<value>` to decode) |
| `26` | **Hex Codec** | Hex encode or decode (`dec:<value>` to decode) |
| `27` | **ROT13 Cipher** | Encode or decode text using ROT13 |
| `28` | **JWT Decoder** | Decode JWT payload JSON (without signature verification) |
| `29` | **Password Gen** | Generate a cryptographically strong random password/token |
| `30` | **Password Entropy** | Estimate password length and bit entropy |
| `31` | **Dir Bruteforce** | Probe common web directories and files (`admin`, `api`, `.git/HEAD`, etc.) |
| `32` | **Robots & Security** | Fetch `robots.txt` and `/.well-known/security.txt` |
| `33` | **HTTP Methods** | Test HTTP `OPTIONS`, `HEAD`, and `GET` responses |
| `34` | **URL Parser** | Break down URL into `scheme`, `host`, `port`, `path`, and `query` |
| `35` | **Log IP Extractor** | Extract IPv4 addresses from a log file (`-e <path>`) |
| `36` | **Regex Extractor** | Extract IPv4 addresses and email addresses from text or file |
| `37` | **JSON Formatter** | Validate and pretty-print JSON strings |
| `38` | **Epoch <-> Date** | Convert Unix timestamp to UTC ISO date (or print current epoch) |
| `39` | **CIDR Calculator** | Calculate network address, netmask, and usable host count |
| `40` | **Quick Recon** | Run gateway detection, local IP lookup, and port scan together |

## Usage

### Interactive Panel Mode
```bash
python omni_tool.py
Enter a number from 1 to 40 to select a tool.Type p to reprint the 40-tool panel.Type q to exit.Direct CLI ModeBash# Quick target recon (Tool 40)
python omni_tool.py -t 40

# Scan custom ports on a specific IP (Tool 04)
python omni_tool.py -t 4 -i 192.168.1.1 -e 53,80,443,8080

# Check HTTP status and security headers (Tool 07)
python omni_tool.py -t 7 -i [http://192.168.1.1](http://192.168.1.1)

# Decode a Base64 string (Tool 24)
python omni_tool.py -t 24 -e "dec:b21uaV90b29s"

# Calculate CIDR subnet info (Tool 39)
python omni_tool.py -t 39 -e "192.168.1.0/24"
CLI FlagsFlagLong FlagDescription-t--toolTool ID (1–40) for direct execution-i--targetTarget IP, domain, or URL-e--extraExtra argument (ports, text, file path, CIDR, etc.)DisclaimerUse only on networks, systems, and web applications you own or have explicit permission to test.