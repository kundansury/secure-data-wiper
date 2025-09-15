"""
Basic Test Suite for Secure Data Wiper
Tests core functionality to ensure the application works correctly
"""

import os
import sys
import tempfile
import unittest
import time
import json
from pathlib import Path

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

try:
    from secure_wiper import SecureWiper
    from certificate_generator import CertificateGenerator
except ImportError as e:
    print(f"Error importing modules: {e}")
    print("Make sure the src directory contains the required modules")
    sys.exit(1)


class TestSecureWiper(unittest.TestCase):
    """Test cases for the SecureWiper class"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.wiper = SecureWiper()
        self.test_dir = tempfile.mkdtemp(prefix="secure_wiper_test_")
        
    def tearDown(self):
        """Clean up test fixtures"""
        # Clean up any remaining test files
        import shutil
        try:
            shutil.rmtree(self.test_dir, ignore_errors=True)
        except:
            pass
    
    def test_get_available_drives(self):
        """Test drive enumeration"""
        drives = self.wiper.get_available_drives()
        self.assertIsInstance(drives, list)
        self.assertGreater(len(drives), 0, "Should find at least one drive")
        
        # Check drive structure
        for drive in drives:
            self.assertIn('device', drive)
            self.assertIn('fstype', drive)
            self.assertIn('total_size', drive)
            self.assertIn('free_size', drive)
    
    def test_generate_random_data(self):
        """Test random data generation"""
        size = 1024
        data = self.wiper.generate_random_data(size)
        
        self.assertEqual(len(data), size)
        self.assertIsInstance(data, bytes)
        
        # Generate another block and ensure they're different
        data2 = self.wiper.generate_random_data(size)
        self.assertNotEqual(data, data2, "Random data should be different each time")
    
    def test_wipe_single_file(self):
        """Test wiping a single file"""
        # Create a test file
        test_file = os.path.join(self.test_dir, "test_file.txt")
        test_content = "This is sensitive test data that should be wiped!"
        
        with open(test_file, 'w') as f:
            f.write(test_content)
        
        # Verify file exists and has content
        self.assertTrue(os.path.exists(test_file))
        
        # Wipe the file
        result = self.wiper.wipe_file_secure(test_file, passes=1)  # Single pass for speed
        
        # Check results
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['passes_completed'], 1)
        self.assertGreater(result['original_size'], 0)
        self.assertIsNotNone(result['verification_hash'])
        
        # File should be deleted after wiping
        self.assertFalse(os.path.exists(test_file))
    
    def test_wipe_empty_file(self):
        """Test wiping an empty file"""
        test_file = os.path.join(self.test_dir, "empty_file.txt")
        
        # Create empty file
        with open(test_file, 'w') as f:
            pass
        
        result = self.wiper.wipe_file_secure(test_file)
        
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['original_size'], 0)
    
    def test_wipe_nonexistent_file(self):
        """Test wiping a file that doesn't exist"""
        fake_file = os.path.join(self.test_dir, "nonexistent.txt")
        
        with self.assertRaises(FileNotFoundError):
            self.wiper.wipe_file_secure(fake_file)
    
    def test_wipe_directory(self):
        """Test wiping a directory with multiple files"""
        # Create test directory structure
        test_subdir = os.path.join(self.test_dir, "subdir")
        os.makedirs(test_subdir)
        
        # Create test files
        files = [
            (os.path.join(self.test_dir, "file1.txt"), "Content 1"),
            (os.path.join(self.test_dir, "file2.txt"), "Content 2"),
            (os.path.join(test_subdir, "file3.txt"), "Content 3")
        ]
        
        for file_path, content in files:
            with open(file_path, 'w') as f:
                f.write(content)
        
        # Wipe the directory
        result = self.wiper.wipe_directory_secure(self.test_dir, passes=1)
        
        # Check results
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['total_files'], 3)
        self.assertEqual(result['files_wiped'], 3)
        self.assertEqual(result['files_failed'], 0)
        
        # Files should be gone
        for file_path, _ in files:
            self.assertFalse(os.path.exists(file_path))
    
    def test_cancellation(self):
        """Test operation cancellation"""
        # Create a larger file that takes time to wipe
        test_file = os.path.join(self.test_dir, "large_file.bin")
        
        # Write 1MB of data
        with open(test_file, 'wb') as f:
            f.write(os.urandom(1024 * 1024))
        
        # Start wiping in a separate thread and cancel immediately
        import threading
        
        def cancel_after_delay():
            time.sleep(0.1)  # Give wipe time to start
            self.wiper.cancel_operation()
        
        cancel_thread = threading.Thread(target=cancel_after_delay)
        cancel_thread.start()
        
        result = self.wiper.wipe_file_secure(test_file, passes=3)
        cancel_thread.join()
        
        # Should be cancelled
        self.assertEqual(result['status'], 'cancelled')
        
        # Reset for next test
        self.wiper.is_cancelled = False


class TestCertificateGenerator(unittest.TestCase):
    """Test cases for the CertificateGenerator class"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.generator = CertificateGenerator()
        self.test_dir = tempfile.mkdtemp(prefix="cert_test_")
        
        # Mock wipe results for testing
        self.mock_wipe_results = {
            'file_path': 'C:\\test\\test_file.txt',
            'original_size': 1024,
            'passes_completed': 3,
            'patterns_used': ['b\'\\x00\'', 'b\'\\xFF\'', 'random'],
            'verification_hash': 'abc123def456789',
            'start_time': time.time() - 60,
            'end_time': time.time(),
            'status': 'success'
        }
    
    def tearDown(self):
        """Clean up test fixtures"""
        import shutil
        try:
            shutil.rmtree(self.test_dir, ignore_errors=True)
        except:
            pass
    
    def test_certificate_authority_setup(self):
        """Test that CA setup works"""
        self.assertIsNotNone(self.generator.private_key, "Private key should be generated")
        self.assertIsNotNone(self.generator.certificate, "Certificate should be generated")
    
    def test_get_system_info(self):
        """Test system information gathering"""
        system_info = self.generator.get_system_info()
        
        self.assertIsInstance(system_info, dict)
        self.assertIn('hostname', system_info)
        self.assertIn('platform', system_info)
        self.assertIn('username', system_info)
    
    def test_create_certificate_data(self):
        """Test certificate data structure creation"""
        cert_data = self.generator.create_certificate_data(self.mock_wipe_results)
        
        # Check main sections
        self.assertIn('certificate_info', cert_data)
        self.assertIn('wipe_operation', cert_data)
        self.assertIn('sanitization_details', cert_data)
        self.assertIn('statistics', cert_data)
        self.assertIn('verification', cert_data)
        self.assertIn('system_info', cert_data)
        
        # Check certificate info
        cert_info = cert_data['certificate_info']
        self.assertIn('id', cert_info)
        self.assertIn('version', cert_info)
        self.assertIn('standard_compliance', cert_info)
        self.assertEqual(cert_info['standard_compliance'], 'NIST SP 800-88 Rev. 1')
    
    def test_sign_certificate(self):
        """Test certificate signing"""
        cert_data = self.generator.create_certificate_data(self.mock_wipe_results)
        signature = self.generator.sign_certificate(cert_data)
        
        self.assertIsInstance(signature, str)
        self.assertGreater(len(signature), 0)
        self.assertNotIn('UNSIGNED', signature)
        self.assertNotIn('SIGNATURE_ERROR', signature)
    
    def test_generate_json_certificate(self):
        """Test JSON certificate generation"""
        cert_path = os.path.join(self.test_dir, 'test_cert.json')
        
        generated_path = self.generator.generate_json_certificate(
            self.mock_wipe_results, 
            cert_path
        )
        
        self.assertEqual(generated_path, cert_path)
        self.assertTrue(os.path.exists(cert_path))
        
        # Verify JSON is valid
        with open(cert_path, 'r') as f:
            cert_data = json.load(f)
        
        self.assertIn('certificate_info', cert_data)
        self.assertIn('digital_signature', cert_data)
        self.assertIn('certificate_hash', cert_data)
    
    def test_verify_certificate(self):
        """Test certificate verification"""
        # Generate a certificate
        cert_path = os.path.join(self.test_dir, 'verify_test.json')
        self.generator.generate_json_certificate(self.mock_wipe_results, cert_path)
        
        # Verify it
        verification_result = self.generator.verify_certificate(cert_path)
        
        self.assertIn('valid', verification_result)
        # Should be True if signature verification works, or None if CA not available
        self.assertIn(verification_result['valid'], [True, None])
    
    def test_determine_operation_type(self):
        """Test operation type determination"""
        file_result = {'file_path': '/test/file.txt'}
        dir_result = {'directory_path': '/test/dir'}
        drive_result = {'drive_path': 'C:\\'}
        unknown_result = {}
        
        self.assertEqual(
            self.generator._determine_operation_type(file_result), 
            'File Wipe'
        )
        self.assertEqual(
            self.generator._determine_operation_type(dir_result), 
            'Directory Wipe'
        )
        self.assertEqual(
            self.generator._determine_operation_type(drive_result), 
            'Free Space Wipe'
        )
        self.assertEqual(
            self.generator._determine_operation_type(unknown_result), 
            'Unknown Operation'
        )


class TestIntegration(unittest.TestCase):
    """Integration tests combining multiple components"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.wiper = SecureWiper()
        self.generator = CertificateGenerator()
        self.test_dir = tempfile.mkdtemp(prefix="integration_test_")
    
    def tearDown(self):
        """Clean up test fixtures"""
        import shutil
        try:
            shutil.rmtree(self.test_dir, ignore_errors=True)
        except:
            pass
    
    def test_complete_workflow(self):
        """Test complete wipe + certificate generation workflow"""
        # Create test file
        test_file = os.path.join(self.test_dir, "workflow_test.txt")
        with open(test_file, 'w') as f:
            f.write("Workflow test data - should be wiped and certified")
        
        # Wipe file
        wipe_result = self.wiper.wipe_file_secure(test_file, passes=1)
        self.assertEqual(wipe_result['status'], 'success')
        
        # Generate certificate
        cert_path = os.path.join(self.test_dir, 'workflow_cert.json')
        cert_path = self.generator.generate_json_certificate(wipe_result, cert_path)
        
        self.assertTrue(os.path.exists(cert_path))
        
        # Verify certificate
        verification = self.generator.verify_certificate(cert_path)
        self.assertIn(verification['valid'], [True, None])  # True or None (if CA unavailable)
        
        # Check certificate contents
        with open(cert_path, 'r') as f:
            cert_data = json.load(f)
        
        self.assertEqual(
            cert_data['wipe_operation']['status'], 
            'success'
        )
        self.assertEqual(
            cert_data['sanitization_details']['passes_completed'], 
            1
        )


def run_tests():
    """Run all tests"""
    print("Running Secure Data Wiper Test Suite...")
    print("=" * 50)
    
    # Create test suite
    test_suite = unittest.TestSuite()
    
    # Add test classes
    test_classes = [TestSecureWiper, TestCertificateGenerator, TestIntegration]
    
    for test_class in test_classes:
        tests = unittest.TestLoader().loadTestsFromTestCase(test_class)
        test_suite.addTests(tests)
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # Print summary
    print("=" * 50)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Success: {result.wasSuccessful()}")
    
    if not result.wasSuccessful():
        print("\nFAILURES:")
        for test, traceback in result.failures:
            print(f"- {test}: {traceback}")
        
        print("\nERRORS:")
        for test, traceback in result.errors:
            print(f"- {test}: {traceback}")
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)