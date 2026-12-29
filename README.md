
# 🦅 CorsHawk

### CORS Security Assessment Tool

CorsHawk is a Python-based command-line tool designed to assess Cross-Origin Resource Sharing (CORS) configurations in web applications.

**Developed by Mukesh | MukeshxSec**

## Features

- CORS wildcard detection
- Origin reflection testing
- Null origin testing
- HTTP status code monitoring
- CORS response header analysis
- Preflight OPTIONS testing
- Response time measurement
- Colorful terminal interface
- Evidence-based security findings

## Technologies

- Python 3
- HTTPX
- Rich

## Installation

```bash
git clone https://github.com/MukeshxSec/CorsHawk.git
cd CorsHawk

python3 -m venv venv
source venv/bin/activate

pip install httpx rich
```

## Usage

```bash
python corshawk.py --help
```

Scan an authorized target:

```bash
python corshawk.py -u https://example.com
```

## Disclaimer

CorsHawk is intended for authorized security testing and educational purposes only.

Only test websites and applications for which you have explicit permission.

All candidate findings require manual validation.

## Author

**Mukesh A**

GitHub: https://github.com/mukesh0x23
