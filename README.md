# Secure Data Wiper MVP

A secure, cross-platform data wiping application for trustworthy IT asset recycling.

## Overview

This MVP provides:
- Secure data wiping using NIST SP 800-88 compliant methods
- Digital certificate generation (PDF and JSON formats)
- Simple one-click GUI interface
- Third-party verification capabilities
- Cross-platform support (Windows focus for MVP)

## Features

- **Secure Wiping**: Multi-pass overwriting using industry-standard patterns
- **Certificate Generation**: Tamper-proof wipe certificates with digital signatures
- **User-Friendly**: One-click interface for general public use
- **Verification**: Third-party certificate validation
- **Compliance**: NIST SP 800-88 aligned wiping standards

## Installation

1. Clone this repository
2. Install Python 3.8+ and required dependencies
3. Run `pip install -r requirements.txt`
4. Launch with `python src/main.py`

## Usage

1. Launch the application
2. Select target drive/device
3. Click "Secure Wipe"
4. Download generated certificate

## Security Notes

**WARNING**: This tool permanently erases data. Use with extreme caution!
- Always backup important data before wiping
- Verify target selection multiple times
- Run as administrator for full disk access

## License

MIT License - See LICENSE file for details

## Contributing

This is an MVP prototype. Production use requires additional security auditing and testing.