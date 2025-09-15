# Secure Data Wiper - User Manual

## Overview

The Secure Data Wiper is a NIST SP 800-88 compliant data sanitization tool designed for trustworthy IT asset recycling. It provides secure data wiping with tamper-proof certificate generation to ensure confidence in device recycling and disposal.

## Features

- **NIST Compliant**: Follows NIST SP 800-88 Rev. 1 standards for data sanitization
- **Multi-pass Overwriting**: Uses industry-standard patterns for secure data destruction  
- **Certificate Generation**: Creates digital certificates in JSON and PDF formats
- **Third-party Verification**: Certificates can be verified independently
- **User-friendly GUI**: Simple, one-click interface for general public use
- **Cross-platform**: Supports Windows (with Linux and Android support planned)

## Installation

### Requirements

- Python 3.8 or higher
- Windows 10/11 (for current version)
- Administrator privileges (recommended for complete disk access)

### Dependencies

Install required Python packages:

```bash
pip install cryptography>=3.4.8 reportlab>=3.6.0 psutil>=5.8.0
```

### Running the Application

1. Download or clone the Secure Data Wiper
2. Navigate to the `src` directory
3. Run the application:
   ```bash
   python main.py
   ```

## User Guide

### Main Interface

The application has three main tabs:

1. **Secure Wipe** - Main wiping functionality
2. **Certificate** - View and generate certificates  
3. **Verify Certificate** - Validate existing certificates

### Performing a Secure Wipe

#### Step 1: Select Target

- **Files**: Click "Select Files" to choose individual files to wipe
- **Folders**: Click "Select Folder" to wipe entire directories
- Selected items will be displayed in the interface

#### Step 2: Configure Options

- **Number of Passes**: Use the slider to set passes (1-7)
  - 3 passes recommended for NIST compliance
  - More passes = more secure but slower
- Default settings are secure for most use cases

#### Step 3: Start Wiping

1. Click the red "START SECURE WIPE" button
2. Confirm the operation in the warning dialogs
3. Monitor progress in the progress bar
4. Cancel operation if needed using the "Cancel" button

⚠️ **WARNING**: This permanently destroys data. There is no undo!

### Certificate Generation

After a successful wipe:

1. The **Certificate** tab will show a preview
2. Click "Generate JSON Certificate" for a machine-readable certificate
3. Click "Generate PDF Certificate" for a human-readable certificate
4. Certificates are saved to the application directory

### Certificate Verification

To verify a certificate:

1. Go to the **Verify Certificate** tab
2. Click "Select Certificate File" and choose a JSON certificate
3. Click "Verify Certificate"
4. Results will show if the certificate is authentic

## Certificate Details

### Certificate Contents

Each certificate includes:

- **Certificate Info**: ID, issuer, timestamp, compliance standard
- **Operation Details**: Type, target, duration, status
- **Sanitization Details**: Method, patterns used, pass count
- **Statistics**: Files processed, success/failure counts, data size
- **Verification**: Cryptographic hash and integrity checks
- **System Info**: Host details for audit trail
- **Digital Signature**: Tamper-proof authentication

### Certificate Types

- **JSON Format**: Machine-readable, includes full technical details
- **PDF Format**: Human-readable report with formatted layout

### Security Features

- **Digital Signatures**: RSA-PSS with SHA-256
- **Tamper Detection**: Certificate hash verification
- **Cryptographic Integrity**: All data cryptographically protected

## NIST SP 800-88 Compliance

This tool implements NIST SP 800-88 Rev. 1 guidelines:

- **Clear**: Overwrite data with fixed patterns
- **Purge**: Multiple pass overwriting with different patterns  
- **Destroy**: Complete data elimination from storage media

### Sanitization Patterns

The tool uses these NIST-compliant patterns:

1. **Pass 1**: All zeros (0x00)
2. **Pass 2**: All ones (0xFF) 
3. **Pass 3**: Random data
4. **Additional Passes**: Alternating patterns (0xAA, 0x55)

## Best Practices

### Before Wiping

- ✅ Backup important data elsewhere
- ✅ Verify you're wiping the correct files/drives
- ✅ Close all other applications
- ✅ Run as Administrator for full access
- ✅ Ensure stable power supply

### During Operation

- ⚠️ Do not power off or disconnect during wiping
- ⚠️ Do not interrupt the process
- ⚠️ Monitor progress and error messages
- ⚠️ Have patience - secure wiping takes time

### After Wiping

- ✅ Save and backup the certificate
- ✅ Verify certificate integrity
- ✅ Keep certificate for compliance records
- ✅ Provide certificate to recycling facility

## Troubleshooting

### Common Issues

**"Permission Denied" errors:**
- Run as Administrator
- Close files/applications using the target data
- Check file/folder permissions

**"File in use" errors:**
- Close all applications
- Restart computer and try again
- Check for system files or processes using the data

**Slow performance:**
- Large files take time (this is normal)
- Close other applications to free resources  
- Check available disk space

**Certificate generation fails:**
- Ensure write permissions in application directory
- Check available disk space
- Verify all dependencies are installed

### Error Codes

- **Status: success** - Operation completed successfully
- **Status: error** - Operation failed due to error
- **Status: cancelled** - User cancelled operation
- **Status: in_progress** - Operation currently running

## Security Considerations

### Data Recovery Risks

- **SSDs**: May have wear-leveling that affects wiping effectiveness
- **Network Drives**: May have backup copies elsewhere
- **System Files**: May be recovered from temporary locations
- **Memory**: Data may persist in RAM/swap files

### Compliance Notes

- This tool meets NIST SP 800-88 requirements for "Clear" level sanitization
- For highly sensitive data, consider "Purge" or "Destroy" methods
- Certificates provide audit trail for compliance purposes
- Keep certificates secure - they contain operation metadata

## Support and Limitations

### Current Limitations

- Windows focus (Linux/Android support planned)
- File-level wiping only (no raw disk support yet)
- No network drive support
- Limited SSD optimization

### MVP Status

This is a Minimum Viable Product (MVP) with core functionality. Production use should include:

- Security audit and testing
- Extended platform support  
- Hardware-specific optimizations
- Enterprise management features

### Getting Help

- Check this documentation first
- Review error messages carefully
- Ensure all requirements are met
- Verify administrator privileges

## Legal and Compliance

### Disclaimer

This software is provided as-is for legitimate data sanitization purposes. Users are responsible for:

- Complying with local laws and regulations
- Ensuring proper data backup before use
- Verifying effectiveness for their specific needs
- Maintaining audit trails and certificates

### Standards Compliance

- **NIST SP 800-88 Rev. 1**: Media Sanitization Guidelines
- **ISO 27001**: Information Security Management
- **GDPR**: Right to erasure compliance support

## Appendix

### Technical Specifications

- **Algorithms**: RSA-PSS, SHA-256, AES
- **Key Size**: 2048-bit RSA keys
- **Hash Function**: SHA-256
- **Wiping Patterns**: NIST SP 800-88 compliant
- **Certificate Format**: JSON Schema compliant

### File Locations

- **Certificates**: Application root directory
- **Logs**: Console output only (MVP)  
- **Configuration**: In-memory (MVP)
- **Temporary Files**: System temp directory

---

**Version**: MVP 1.0  
**Last Updated**: 2025-09-15  
**Document Version**: 1.0