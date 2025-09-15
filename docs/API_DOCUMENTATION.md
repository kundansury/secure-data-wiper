# Secure Data Wiper - API Documentation

## Overview

This document provides technical API documentation for developers who want to integrate or extend the Secure Data Wiper functionality.

## Architecture

The application consists of three main modules:

1. **`secure_wiper.py`** - Core data wiping functionality
2. **`certificate_generator.py`** - Certificate creation and verification  
3. **`main.py`** - GUI application and integration

## Core Classes

### SecureWiper Class

The main class responsible for secure data sanitization.

```python
from secure_wiper import SecureWiper

wiper = SecureWiper()
```

#### Methods

##### `__init__(self)`

Initialize a new SecureWiper instance.

##### `set_progress_callback(self, callback: Callable[[float, str], None])`

Set a callback function to receive progress updates during wiping operations.

**Parameters:**
- `callback`: Function that accepts progress percentage (0-100) and status message

**Example:**
```python
def progress_handler(progress, status):
    print(f"{progress}%: {status}")

wiper.set_progress_callback(progress_handler)
```

##### `cancel_operation(self)`

Cancel the current wiping operation (if running).

##### `get_available_drives(self) -> List[dict]`

Get information about available storage drives.

**Returns:** List of dictionaries with drive information:
```python
{
    'device': 'C:',
    'mountpoint': 'C:\\',
    'fstype': 'NTFS',
    'total_size': 1000000000000,  # bytes
    'used_size': 500000000000,    # bytes  
    'free_size': 500000000000     # bytes
}
```

##### `wipe_file_secure(self, file_path: str, passes: int = 3) -> dict`

Securely wipe a single file using multiple overwrite passes.

**Parameters:**
- `file_path`: Absolute path to file to wipe
- `passes`: Number of overwrite passes (default: 3)

**Returns:** Dictionary with operation results:
```python
{
    'file_path': '/path/to/file.txt',
    'original_size': 1024,
    'passes_completed': 3,
    'patterns_used': ['b\'\\x00\'', 'b\'\\xFF\'', 'random'],
    'verification_hash': 'sha256_hash_string',
    'start_time': 1634567890.123,
    'end_time': 1634567920.456,
    'status': 'success'  # or 'error', 'cancelled'
}
```

**Raises:**
- `FileNotFoundError`: If file does not exist

##### `wipe_directory_secure(self, directory_path: str, passes: int = 3) -> dict`

Recursively wipe all files in a directory.

**Parameters:**
- `directory_path`: Path to directory to wipe
- `passes`: Number of passes per file

**Returns:** Dictionary with summary results:
```python
{
    'directory_path': '/path/to/dir',
    'total_files': 10,
    'files_wiped': 9,
    'files_failed': 1,
    'total_size_wiped': 1048576,
    'file_results': [...],  # Individual file results
    'start_time': 1634567890.123,
    'end_time': 1634567920.456,
    'status': 'success'
}
```

##### `wipe_free_space(self, drive_path: str) -> dict`

Wipe free space on a drive by filling with random data then wiping the temporary files.

**Parameters:**
- `drive_path`: Drive path (e.g., 'C:\\')

**Returns:** Operation results dictionary

##### `generate_random_data(self, size: int) -> bytes`

Generate cryptographically secure random data.

**Parameters:**
- `size`: Number of bytes to generate

**Returns:** Random bytes

#### Class Constants

##### `NIST_PATTERNS`

List of NIST SP 800-88 compliant wiping patterns:
```python
[
    b'\x00',    # All zeros
    b'\xFF',    # All ones  
    b'\xAA',    # Alternating pattern 1
    b'\x55',    # Alternating pattern 2
    'random'    # Random data
]
```

### CertificateGenerator Class

Handles generation and verification of tamper-proof wipe certificates.

```python
from certificate_generator import CertificateGenerator

generator = CertificateGenerator()
```

#### Methods

##### `__init__(self)`

Initialize certificate generator and set up internal certificate authority.

##### `create_certificate_data(self, wipe_results: dict, certificate_id: str = None) -> dict`

Create structured certificate data from wipe operation results.

**Parameters:**
- `wipe_results`: Results dictionary from wipe operation
- `certificate_id`: Optional custom certificate ID

**Returns:** Structured certificate data dictionary

##### `generate_json_certificate(self, wipe_results: dict, output_path: str = None) -> str`

Generate a JSON format certificate file.

**Parameters:**
- `wipe_results`: Results from wipe operation
- `output_path`: Optional output file path

**Returns:** Path to generated certificate file

**Example:**
```python
# After wiping operation
cert_path = generator.generate_json_certificate(wipe_results)
print(f"Certificate saved to: {cert_path}")
```

##### `generate_pdf_certificate(self, wipe_results: dict, output_path: str = None) -> str`

Generate a PDF format certificate file.

**Parameters:**
- `wipe_results`: Results from wipe operation  
- `output_path`: Optional output file path

**Returns:** Path to generated certificate file

**Raises:**
- `ImportError`: If ReportLab library not available

##### `verify_certificate(self, certificate_path: str) -> dict`

Verify the authenticity and integrity of a JSON certificate.

**Parameters:**
- `certificate_path`: Path to certificate file

**Returns:** Verification results:
```python
{
    'valid': True,  # True, False, or None
    'certificate_id': 'ABC123DEF456',
    'issued_at': '2025-09-15T11:30:00Z',
    'operation_type': 'File Wipe',
    'verification_method': 'Digital Signature'
}
```

##### `sign_certificate(self, certificate_data: dict) -> str`

Create a digital signature for certificate data.

**Parameters:**
- `certificate_data`: Certificate data to sign

**Returns:** Base64 encoded signature string

##### `get_system_info(self) -> dict`

Gather system information for certificate metadata.

**Returns:** System information dictionary

## Certificate Format

### JSON Certificate Schema

JSON certificates follow this structure:

```json
{
    "certificate_info": {
        "id": "ABC123DEF456",
        "version": "1.0",
        "issuer": "Secure Data Wiper CA",
        "issued_at": "2025-09-15T11:30:00Z",
        "standard_compliance": "NIST SP 800-88 Rev. 1",
        "certificate_type": "Data Sanitization Certificate"
    },
    "wipe_operation": {
        "operation_type": "File Wipe",
        "target_path": "C:\\sensitive_file.doc",
        "start_time": "2025-09-15T11:29:30Z",
        "end_time": "2025-09-15T11:30:00Z", 
        "duration_seconds": 30.5,
        "status": "success"
    },
    "sanitization_details": {
        "method": "Multi-pass Overwriting",
        "patterns_used": ["b'\\x00'", "b'\\xFF'", "random"],
        "passes_completed": 3,
        "nist_compliant": true,
        "verification_performed": true
    },
    "statistics": {
        "total_files_processed": 1,
        "total_data_size_bytes": 1048576,
        "total_data_size_mb": 1.0,
        "files_successfully_wiped": 1,
        "files_failed": 0,
        "free_space_wiped_bytes": 0
    },
    "verification": {
        "verification_hash": "sha256_hash_of_final_overwrite",
        "integrity_check": true,
        "verification_method": "SHA-256"
    },
    "system_info": {
        "hostname": "COMPUTER-NAME",
        "platform": "Windows-10-10.0.19041-SP0",
        "architecture": "64bit",
        "processor": "Intel64 Family 6 Model 142 Stepping 10, GenuineIntel",
        "python_version": "3.9.7",
        "username": "user"
    },
    "digital_signature": {
        "algorithm": "RSA-PSS with SHA-256",
        "signature": "base64_encoded_signature",
        "public_key_fingerprint": "ABC123DEF456"
    },
    "certificate_hash": "sha256_hash_of_certificate_content",
    "raw_results": { /* Complete wipe operation results */ }
}
```

## Usage Examples

### Basic File Wiping

```python
from secure_wiper import SecureWiper
from certificate_generator import CertificateGenerator

# Initialize components
wiper = SecureWiper()
cert_gen = CertificateGenerator()

# Wipe a file
result = wiper.wipe_file_secure("C:\\temp\\sensitive_file.doc", passes=3)

if result['status'] == 'success':
    print("File wiped successfully!")
    
    # Generate certificate
    cert_path = cert_gen.generate_json_certificate(result)
    print(f"Certificate: {cert_path}")
else:
    print(f"Wipe failed: {result}")
```

### Directory Wiping with Progress Tracking

```python
def track_progress(progress, status):
    print(f"[{progress:6.2f}%] {status}")

wiper = SecureWiper()
wiper.set_progress_callback(track_progress)

# Wipe directory
result = wiper.wipe_directory_secure("C:\\temp\\sensitive_folder")
print(f"Wiped {result['files_wiped']} files successfully")
```

### Certificate Verification

```python
cert_gen = CertificateGenerator()

# Verify certificate
verification = cert_gen.verify_certificate("certificate.json")

if verification['valid'] is True:
    print("✅ Certificate is authentic and valid")
    print(f"Certificate ID: {verification['certificate_id']}")
elif verification['valid'] is False:
    print("❌ Certificate validation failed")
    print(f"Reason: {verification['reason']}")
else:
    print("⚠️ Certificate validation inconclusive")
```

## Error Handling

### Common Exceptions

- **`FileNotFoundError`**: Target file/directory does not exist
- **`PermissionError`**: Insufficient permissions to access file
- **`OSError`**: General I/O errors (disk full, hardware issues)
- **`ImportError`**: Missing dependencies (e.g., ReportLab for PDF)

### Error Status Codes

Operations return status in their result dictionaries:

- `'success'`: Operation completed successfully
- `'error'`: Operation failed due to error
- `'cancelled'`: Operation cancelled by user
- `'in_progress'`: Operation currently running

### Best Practices

1. **Always check operation status** before proceeding
2. **Handle exceptions** around file operations
3. **Verify write permissions** before wiping
4. **Use try-except blocks** for robust error handling
5. **Check certificate verification results** before trusting certificates

## Security Considerations

### Cryptographic Details

- **RSA Key Size**: 2048-bit keys for digital signatures
- **Hash Algorithm**: SHA-256 for integrity verification
- **Signature Algorithm**: RSA-PSS with SHA-256
- **Random Data**: Uses `os.urandom()` for cryptographically secure randomness

### Certificate Security

- Certificates include cryptographic signatures to prevent tampering
- Certificate hashes verify data integrity
- Public key fingerprints enable signature verification
- Full audit trail included in certificate metadata

### Limitations

- **SSD Limitations**: Wear-leveling may affect wipe effectiveness
- **File System Recovery**: Some data may persist in file system metadata
- **Memory Persistence**: Data may remain in RAM/swap files
- **Network Storage**: Remote backups not addressed

## Integration Guide

### GUI Integration

The main GUI (`main.py`) demonstrates complete integration:

```python
# Initialize components
self.wiper = SecureWiper()
self.cert_generator = CertificateGenerator()

# Set up progress callback
self.wiper.set_progress_callback(self.update_progress)

# Perform wipe in separate thread
threading.Thread(target=self._perform_wipe).start()
```

### Custom Applications

For custom applications:

1. Import required classes
2. Set up progress callbacks (optional)
3. Perform wipe operations
4. Generate certificates
5. Handle errors appropriately

### Batch Processing

```python
def batch_wipe_files(file_list, passes=3):
    """Wipe multiple files and generate certificates"""
    wiper = SecureWiper()
    cert_gen = CertificateGenerator()
    
    results = []
    for file_path in file_list:
        try:
            result = wiper.wipe_file_secure(file_path, passes)
            if result['status'] == 'success':
                cert_path = cert_gen.generate_json_certificate(result)
                result['certificate'] = cert_path
            results.append(result)
        except Exception as e:
            results.append({
                'file_path': file_path,
                'status': 'error',
                'error': str(e)
            })
    
    return results
```

## Testing

### Unit Tests

Run the test suite:

```bash
cd tests
python test_basic.py
```

### Manual Testing

Create test files and verify wiping:

```python
# Create test file
with open("test_file.txt", "w") as f:
    f.write("Sensitive test data")

# Wipe and verify
wiper = SecureWiper()
result = wiper.wipe_file_secure("test_file.txt")

# File should be gone
assert not os.path.exists("test_file.txt")
assert result['status'] == 'success'
```

---

**API Version**: MVP 1.0  
**Last Updated**: 2025-09-15  
**Compatibility**: Python 3.8+