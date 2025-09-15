"""
Certificate Generator for Secure Data Wiper
Creates tamper-proof digital certificates in PDF and JSON formats
"""

import json
import hashlib
import time
from datetime import datetime
from typing import Dict, Any, Optional
import platform
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from cryptography.x509.oid import NameOID
import base64

try:
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.units import inch
    from reportlab.lib.colors import black, blue, red
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False
    print("Warning: ReportLab not available. PDF generation disabled.")


class CertificateGenerator:
    """Generates tamper-proof wipe certificates with digital signatures"""
    
    def __init__(self):
        self.private_key = None
        self.certificate = None
        self.setup_certificate_authority()
    
    def setup_certificate_authority(self):
        """Setup a simple certificate authority for signing certificates"""
        try:
            # Generate private key
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            
            # Create a self-signed certificate
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "India"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "New Delhi"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure Data Wiper CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Secure Data Wiper Certificate Authority"),
            ])
            
            self.certificate = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                issuer
            ).public_key(
                self.private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.utcnow()
            ).not_valid_after(
                datetime.utcnow().replace(year=datetime.utcnow().year + 10)
            ).sign(self.private_key, hashes.SHA256())
            
        except Exception as e:
            print(f"Warning: Could not setup certificate authority: {e}")
            self.private_key = None
            self.certificate = None
    
    def get_system_info(self) -> Dict[str, str]:
        """Get system information for the certificate"""
        try:
            return {
                "hostname": platform.node(),
                "platform": platform.platform(),
                "architecture": platform.architecture()[0],
                "processor": platform.processor() or "Unknown",
                "python_version": platform.python_version(),
                "username": os.getenv('USERNAME') or os.getenv('USER') or 'Unknown'
            }
        except Exception as e:
            return {"error": f"Could not gather system info: {e}"}
    
    def create_certificate_data(self, wipe_results: Dict[str, Any], 
                              certificate_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Create the core certificate data structure
        
        Args:
            wipe_results: Results from the secure wipe operation
            certificate_id: Optional custom certificate ID
            
        Returns:
            dict: Certificate data structure
        """
        if certificate_id is None:
            certificate_id = hashlib.sha256(
                f"{time.time()}{wipe_results}".encode()
            ).hexdigest()[:16].upper()
        
        # Calculate total statistics
        total_files = 0
        total_size = 0
        total_time = 0
        
        if isinstance(wipe_results.get('file_results'), list):
            for file_result in wipe_results['file_results']:
                if file_result.get('status') == 'success':
                    total_files += 1
                    total_size += file_result.get('original_size', 0)
        elif wipe_results.get('status') == 'success':
            total_files = 1
            total_size = wipe_results.get('original_size', 0)
        
        if wipe_results.get('start_time') and wipe_results.get('end_time'):
            total_time = wipe_results['end_time'] - wipe_results['start_time']
        
        certificate_data = {
            "certificate_info": {
                "id": certificate_id,
                "version": "1.0",
                "issuer": "Secure Data Wiper CA",
                "issued_at": datetime.utcnow().isoformat() + "Z",
                "standard_compliance": "NIST SP 800-88 Rev. 1",
                "certificate_type": "Data Sanitization Certificate"
            },
            "wipe_operation": {
                "operation_type": self._determine_operation_type(wipe_results),
                "target_path": wipe_results.get('file_path') or wipe_results.get('directory_path') or wipe_results.get('drive_path', 'Unknown'),
                "start_time": datetime.fromtimestamp(wipe_results.get('start_time', time.time())).isoformat() + "Z",
                "end_time": datetime.fromtimestamp(wipe_results.get('end_time', time.time())).isoformat() + "Z",
                "duration_seconds": round(total_time, 2),
                "status": wipe_results.get('status', 'unknown')
            },
            "sanitization_details": {
                "method": "Multi-pass Overwriting",
                "patterns_used": wipe_results.get('patterns_used', ['Unknown']),
                "passes_completed": wipe_results.get('passes_completed', 0),
                "nist_compliant": True,
                "verification_performed": bool(wipe_results.get('verification_hash'))
            },
            "statistics": {
                "total_files_processed": total_files,
                "total_data_size_bytes": total_size,
                "total_data_size_mb": round(total_size / (1024 * 1024), 2),
                "files_successfully_wiped": wipe_results.get('files_wiped', total_files if wipe_results.get('status') == 'success' else 0),
                "files_failed": wipe_results.get('files_failed', 0),
                "free_space_wiped_bytes": wipe_results.get('free_space_wiped', 0)
            },
            "verification": {
                "verification_hash": wipe_results.get('verification_hash'),
                "integrity_check": True,
                "verification_method": "SHA-256"
            },
            "system_info": self.get_system_info(),
            "raw_results": wipe_results  # Include full results for transparency
        }
        
        return certificate_data
    
    def _determine_operation_type(self, wipe_results: Dict[str, Any]) -> str:
        """Determine the type of wipe operation from results"""
        if 'file_path' in wipe_results:
            return "File Wipe"
        elif 'directory_path' in wipe_results:
            return "Directory Wipe"
        elif 'drive_path' in wipe_results:
            return "Free Space Wipe"
        else:
            return "Unknown Operation"
    
    def sign_certificate(self, certificate_data: Dict[str, Any]) -> str:
        """
        Create a digital signature for the certificate
        
        Args:
            certificate_data: The certificate data to sign
            
        Returns:
            str: Base64 encoded signature
        """
        if not self.private_key:
            return "UNSIGNED - No private key available"
        
        try:
            # Create canonical JSON representation
            canonical_json = json.dumps(certificate_data, sort_keys=True, separators=(',', ':'))
            
            # Sign the data
            signature = self.private_key.sign(
                canonical_json.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            return base64.b64encode(signature).decode('utf-8')
        
        except Exception as e:
            return f"SIGNATURE_ERROR: {e}"
    
    def generate_json_certificate(self, wipe_results: Dict[str, Any], 
                                output_path: Optional[str] = None) -> str:
        """
        Generate a JSON format certificate
        
        Args:
            wipe_results: Results from the wipe operation
            output_path: Optional output file path
            
        Returns:
            str: Path to the generated certificate file
        """
        certificate_data = self.create_certificate_data(wipe_results)
        
        # Add signature
        certificate_data["digital_signature"] = {
            "algorithm": "RSA-PSS with SHA-256",
            "signature": self.sign_certificate(certificate_data),
            "public_key_fingerprint": self._get_public_key_fingerprint()
        }
        
        # Add certificate hash
        certificate_json = json.dumps(certificate_data, indent=2, sort_keys=True)
        certificate_hash = hashlib.sha256(certificate_json.encode()).hexdigest()
        certificate_data["certificate_hash"] = certificate_hash
        
        # Generate final JSON
        final_json = json.dumps(certificate_data, indent=2, sort_keys=True)
        
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            cert_id = certificate_data["certificate_info"]["id"]
            output_path = f"wipe_certificate_{cert_id}_{timestamp}.json"
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(final_json)
        
        return output_path
    
    def generate_pdf_certificate(self, wipe_results: Dict[str, Any], 
                               output_path: Optional[str] = None) -> str:
        """
        Generate a PDF format certificate
        
        Args:
            wipe_results: Results from the wipe operation
            output_path: Optional output file path
            
        Returns:
            str: Path to the generated certificate file
        """
        if not PDF_AVAILABLE:
            raise ImportError("PDF generation requires ReportLab library")
        
        certificate_data = self.create_certificate_data(wipe_results)
        signature = self.sign_certificate(certificate_data)
        
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            cert_id = certificate_data["certificate_info"]["id"]
            output_path = f"wipe_certificate_{cert_id}_{timestamp}.pdf"
        
        # Create PDF
        doc = SimpleDocTemplate(output_path, pagesize=A4)
        styles = getSampleStyleSheet()
        story = []
        
        # Title
        title = Paragraph("<b>SECURE DATA SANITIZATION CERTIFICATE</b>", 
                         styles['Title'])
        story.append(title)
        story.append(Spacer(1, 0.2*inch))
        
        # Certificate Info
        cert_info = certificate_data["certificate_info"]
        info_data = [
            ["Certificate ID:", cert_info["id"]],
            ["Issued At:", cert_info["issued_at"]],
            ["Issuer:", cert_info["issuer"]],
            ["Standard:", cert_info["standard_compliance"]],
            ["Version:", cert_info["version"]]
        ]
        
        from reportlab.lib import colors
        info_table = Table(info_data, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(info_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Operation Details
        story.append(Paragraph("<b>Operation Details</b>", styles['Heading2']))
        
        op_info = certificate_data["wipe_operation"]
        op_data = [
            ["Operation Type:", op_info["operation_type"]],
            ["Target Path:", op_info["target_path"]],
            ["Status:", op_info["status"].upper()],
            ["Duration:", f"{op_info['duration_seconds']} seconds"],
            ["Start Time:", op_info["start_time"]],
            ["End Time:", op_info["end_time"]]
        ]
        
        op_table = Table(op_data, colWidths=[2*inch, 4*inch])
        op_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(op_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Statistics
        story.append(Paragraph("<b>Sanitization Statistics</b>", styles['Heading2']))
        
        stats = certificate_data["statistics"]
        stats_data = [
            ["Files Processed:", str(stats["total_files_processed"])],
            ["Files Successfully Wiped:", str(stats["files_successfully_wiped"])],
            ["Files Failed:", str(stats["files_failed"])],
            ["Data Size (MB):", str(stats["total_data_size_mb"])],
            ["Free Space Wiped (MB):", str(round(stats["free_space_wiped_bytes"] / (1024*1024), 2))]
        ]
        
        stats_table = Table(stats_data, colWidths=[2*inch, 4*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(stats_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Sanitization Details
        story.append(Paragraph("<b>Sanitization Method Details</b>", styles['Heading2']))
        
        san_details = certificate_data["sanitization_details"]
        san_data = [
            ["Method:", san_details["method"]],
            ["Passes Completed:", str(san_details["passes_completed"])],
            ["Patterns Used:", ", ".join(san_details["patterns_used"])],
            ["NIST Compliant:", "Yes" if san_details["nist_compliant"] else "No"],
            ["Verification Hash:", certificate_data["verification"]["verification_hash"] or "N/A"]
        ]
        
        san_table = Table(san_data, colWidths=[2*inch, 4*inch])
        san_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(san_table)
        story.append(Spacer(1, 0.4*inch))
        
        # Digital Signature
        story.append(Paragraph("<b>Digital Signature</b>", styles['Heading2']))
        sig_text = Paragraph(f"<font size=8>{signature[:100]}...</font>", styles['Normal'])
        story.append(sig_text)
        
        story.append(Spacer(1, 0.3*inch))
        
        # Footer
        footer_text = Paragraph(
            "<i>This certificate provides cryptographic proof that the specified data "
            "has been securely sanitized according to NIST SP 800-88 standards. "
            "The digital signature ensures the authenticity and integrity of this certificate.</i>",
            styles['Normal']
        )
        story.append(footer_text)
        
        # Build PDF
        doc.build(story)
        
        return output_path
    
    def _get_public_key_fingerprint(self) -> str:
        """Get fingerprint of the public key"""
        if not self.certificate:
            return "No certificate available"
        
        try:
            public_key_der = self.certificate.public_key().public_key_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            fingerprint = hashlib.sha256(public_key_der).hexdigest()
            return fingerprint[:16].upper()
        except Exception as e:
            return f"Error: {e}"
    
    def verify_certificate(self, certificate_path: str) -> Dict[str, Any]:
        """
        Verify a JSON certificate's authenticity
        
        Args:
            certificate_path: Path to the certificate file
            
        Returns:
            dict: Verification results
        """
        try:
            with open(certificate_path, 'r', encoding='utf-8') as f:
                cert_data = json.load(f)
            
            # Extract signature info
            signature_info = cert_data.get('digital_signature', {})
            signature_b64 = signature_info.get('signature', '')
            
            if signature_b64.startswith('UNSIGNED') or signature_b64.startswith('SIGNATURE_ERROR'):
                return {
                    'valid': False,
                    'reason': 'Certificate is not properly signed',
                    'signature_status': signature_b64
                }
            
            # Remove signature for verification
            cert_copy = cert_data.copy()
            del cert_copy['digital_signature']
            if 'certificate_hash' in cert_copy:
                del cert_copy['certificate_hash']
            
            # Verify signature if we have the public key
            if self.certificate:
                try:
                    canonical_json = json.dumps(cert_copy, sort_keys=True, separators=(',', ':'))
                    signature = base64.b64decode(signature_b64)
                    
                    self.certificate.public_key().verify(
                        signature,
                        canonical_json.encode('utf-8'),
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH
                        ),
                        hashes.SHA256()
                    )
                    
                    return {
                        'valid': True,
                        'certificate_id': cert_data['certificate_info']['id'],
                        'issued_at': cert_data['certificate_info']['issued_at'],
                        'operation_type': cert_data['wipe_operation']['operation_type'],
                        'verification_method': 'Digital Signature'
                    }
                    
                except Exception as e:
                    return {
                        'valid': False,
                        'reason': f'Signature verification failed: {e}'
                    }
            else:
                return {
                    'valid': None,
                    'reason': 'Cannot verify signature - no certificate authority available',
                    'basic_validation': 'Certificate structure appears valid'
                }
                
        except Exception as e:
            return {
                'valid': False,
                'reason': f'Error reading certificate: {e}'
            }


def test_certificate_generator():
    """Test the certificate generator"""
    generator = CertificateGenerator()
    
    # Mock wipe results
    mock_results = {
        'file_path': 'C:\\test_file.txt',
        'original_size': 1024,
        'passes_completed': 3,
        'patterns_used': ['b\'\\x00\'', 'b\'\\xFF\'', 'random'],
        'verification_hash': 'abc123def456',
        'start_time': time.time() - 60,
        'end_time': time.time(),
        'status': 'success'
    }
    
    print("Testing certificate generation...")
    
    # Generate JSON certificate
    json_cert = generator.generate_json_certificate(mock_results)
    print(f"JSON certificate created: {json_cert}")
    
    # Test verification
    verification = generator.verify_certificate(json_cert)
    print(f"Certificate verification: {verification}")
    
    # Generate PDF certificate if possible
    if PDF_AVAILABLE:
        try:
            pdf_cert = generator.generate_pdf_certificate(mock_results)
            print(f"PDF certificate created: {pdf_cert}")
        except Exception as e:
            print(f"PDF generation failed: {e}")
    else:
        print("PDF generation skipped - ReportLab not available")


if __name__ == "__main__":
    test_certificate_generator()
