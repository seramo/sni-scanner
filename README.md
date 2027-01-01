# SNI Scanner

A lightweight tool to scan common CDN ports on a list of IPs and domains.

## Description

The **SNI Scanner** checks which domains and IPs really work on the ports used by CDN providers like Cloudflare. It shows the working ones first, sorted by speed, and saves the result to a file.

## Features

- Works on Windows, macOS, Linux and Android, with nothing else to install
- Accepts both IPs and domains
- Checks the connection, the certificate and the web reply, not only the open port
- Finds addresses that change your IP on the way (hijacked routes)
- Scans many addresses at the same time
- Retries failed ports
- Shows why an address does not work

## Getting Started

Download the file for your device:

| Your device | File |
|---|---|
| Windows | [sni-scanner_windows_amd64.exe](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_windows_amd64.exe) |
| Windows on ARM | [sni-scanner_windows_arm64.exe](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_windows_arm64.exe) |
| Mac with Apple chip (M1 or newer) | [sni-scanner_macos_arm64](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_macos_arm64) |
| Mac with Intel chip | [sni-scanner_macos_amd64](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_macos_amd64) |
| Linux | [sni-scanner_linux_amd64](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_linux_amd64) |
| Linux on ARM | [sni-scanner_linux_arm64](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_linux_arm64) |
| Android (Termux) | [sni-scanner_android_arm64](https://github.com/seramo/sni-scanner/releases/latest/download/sni-scanner_android_arm64) |

On macOS, Linux and Android, run this once:

```bash
mv sni-scanner_* sni-scanner
chmod +x sni-scanner
```

If macOS blocks it:

```bash
xattr -d com.apple.quarantine sni-scanner
```

## Usage

Turn off your VPN first.

### Step 1: Prepare Targets File

Create a file named `targets.txt` next to the program:

```txt
104.19.229.21
example.com
hcaptcha.com
```

Without this file, the program asks you for the addresses.

### Step 2: Run the Scanner

On Windows, double-click the program. On other systems:

```bash
./sni-scanner
```

Without a file:

```bash
./sni-scanner example.com 104.19.229.21
```

Custom example:

```bash
./sni-scanner --targets my-list.txt --timeout 5 --retry 2
```

## CLI Options

| Option | Default | Description | Example |
|---|---|---|---|
| `--targets` | `targets.txt` | Targets file containing domains/IPs | `--targets my-list.txt` |
| `--result` | `result.txt` | Result file | `--result my-result.txt` |
| `--sni` | `www.cloudflare.com` | Domain to test IPs with | `--sni example.com` |
| `--ip` | `auto` | Your public IP, if it is not found correctly | `--ip 1.2.3.4` |
| `--timeout` | `2` | Timeout in seconds | `--timeout 5` |
| `--retry` | `1` | Retry count for failed ports | `--retry 2` |
| `--version` | - | Show version | `--version` |
| `--help` | - | Show help | `--help` |

## Output Example

```txt
Your IP: 203.0.113.7

Working (3)
ADDRESS        IP             TIME    PORTS

hcaptcha.com   104.19.229.21  84ms    443 2053 2083 2087 2096 8443
               104.19.230.21  88ms    443 2053 2083 2087 2096 8443

104.19.230.21  104.19.230.21  91ms    443 2053 2083 2087 2096 8443

example.com    104.20.23.154  120ms   443 2053 8443

Not working (3)
8.8.8.8      wrong certificate
192.0.2.10   different IP
bad.example  domain not found

Done in 6s, 2027-01-01 16:30
Saved to result.txt
```

The same result, without your IP, is saved to `result.txt`, so you can check it later. Each address is shown with its working IPs, fastest first.

## Notes

- Ports `443`, `2053`, `2083`, `2087`, `2096` and `8443` are always scanned
- IPs are tested with the domain `www.cloudflare.com`; use `--sni` to change it
- Your IP is found with `chabokan.net` and compared with the one Cloudflare sees in `/cdn-cgi/trace`; `different IP` means something on the way changed it
- If every address shows `different IP`, turn off your VPN or set the right IP with `--ip`
- If your IP is not found, the scan continues without this check
- On slow internet, use `--timeout 5 --retry 2`
- If more than 10 addresses fail, the screen shows only the number for each reason; `result.txt` lists them all
- It does NOT perform SNI spoofing

## Build

With [Go](https://go.dev/dl/) 1.26 or newer:

```bash
go build
```

## Contribution

Contributions and improvements are welcome. Feel free to submit a Pull Request.