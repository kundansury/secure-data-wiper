"""
Secure Data Wiper - Core wiping functionality
Implements NIST SP 800-88 compliant data sanitization
"""

import os
import random
import hashlib
import time
from typing import List, Callable, Optional
import psutil


class SecureWiper:
    """Core secure data wiping class implementing NIST SP 800-88 standards"""
    
    # NIST SP 800-88 compliant wiping patterns
    NIST_PATTERNS = [
        b'\x00',  # All zeros
        b'\xFF',  # All ones
        b'\xAA',  # Alternating pattern 1
        b'\x55',  # Alternating pattern 2
        'random'  # Random data
    ]
    
    def __init__(self):
        self.progress_callback: Optional[Callable[[float, str], None]] = None
        self.is_cancelled = False
    
    def set_progress_callback(self, callback: Callable[[float, str], None]):
        """Set callback function for progress updates"""
        self.progress_callback = callback
    
    def cancel_operation(self):
        """Cancel the current wiping operation"""
        self.is_cancelled = True
    
    def get_available_drives(self) -> List[dict]:
        """Get list of available drives for wiping"""
        drives = []
        for partition in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                drives.append({
                    'device': partition.device,
                    'mountpoint': partition.mountpoint,
                    'fstype': partition.fstype,
                    'total_size': usage.total,
                    'used_size': usage.used,
                    'free_size': usage.free
                })
            except (PermissionError, FileNotFoundError):
                # Skip inaccessible drives
                continue
        return drives
    
    def generate_random_data(self, size: int) -> bytes:
        """Generate cryptographically secure random data"""
        return os.urandom(size)
    
    def wipe_file_secure(self, file_path: str, passes: int = 3) -> dict:
        """
        Securely wipe a single file using multiple passes
        
        Args:
            file_path: Path to file to wipe
            passes: Number of wiping passes (default 3 for NIST compliance)
            
        Returns:
            dict: Wipe operation results including verification hash
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        
        file_size = os.path.getsize(file_path)
        if file_size == 0:
            return {"status": "success", "message": "Empty file", "hash": None}
        
        results = {
            "file_path": file_path,
            "original_size": file_size,
            "passes_completed": 0,
            "patterns_used": [],
            "verification_hash": None,
            "start_time": time.time(),
            "end_time": None,
            "status": "in_progress"
        }
        
        try:
            with open(file_path, "r+b") as f:
                for pass_num in range(passes):
                    if self.is_cancelled:
                        results["status"] = "cancelled"
                        return results
                    
                    # Select pattern for this pass
                    if pass_num < len(self.NIST_PATTERNS):
                        pattern = self.NIST_PATTERNS[pass_num]
                    else:
                        pattern = 'random'
                    
                    results["patterns_used"].append(str(pattern))
                    
                    # Update progress
                    progress = (pass_num / passes) * 100
                    if self.progress_callback:
                        self.progress_callback(progress, f"Pass {pass_num + 1}/{passes}: {pattern}")
                    
                    # Perform the wipe pass
                    f.seek(0)
                    if pattern == 'random':
                        # Write random data in chunks for better performance
                        chunk_size = min(1024 * 1024, file_size)  # 1MB chunks
                        for chunk_start in range(0, file_size, chunk_size):
                            if self.is_cancelled:
                                break
                            chunk_size_actual = min(chunk_size, file_size - chunk_start)
                            random_data = self.generate_random_data(chunk_size_actual)
                            f.write(random_data)
                    else:
                        # Write pattern data
                        pattern_data = pattern * file_size
                        f.write(pattern_data)
                    
                    f.flush()
                    os.fsync(f.fileno())  # Force write to disk
                    results["passes_completed"] += 1
                
                # Final verification pass - read back and hash
                f.seek(0)
                final_hash = hashlib.sha256()
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    final_hash.update(chunk)
                
                results["verification_hash"] = final_hash.hexdigest()
            
            # Delete the file after wiping
            os.remove(file_path)
            
            results["end_time"] = time.time()
            results["status"] = "success"
            
            if self.progress_callback:
                self.progress_callback(100.0, "File securely wiped and deleted")
            
        except Exception as e:
            results["status"] = "error"
            results["error"] = str(e)
            results["end_time"] = time.time()
        
        return results
    
    def wipe_directory_secure(self, directory_path: str, passes: int = 3) -> dict:
        """
        Recursively wipe all files in a directory
        
        Args:
            directory_path: Path to directory to wipe
            passes: Number of wiping passes per file
            
        Returns:
            dict: Summary of wipe operations
        """
        if not os.path.exists(directory_path):
            raise FileNotFoundError(f"Directory not found: {directory_path}")
        
        results = {
            "directory_path": directory_path,
            "total_files": 0,
            "files_wiped": 0,
            "files_failed": 0,
            "total_size_wiped": 0,
            "file_results": [],
            "start_time": time.time(),
            "end_time": None,
            "status": "in_progress"
        }
        
        try:
            # Count total files first
            for root, dirs, files in os.walk(directory_path):
                results["total_files"] += len(files)
            
            file_count = 0
            for root, dirs, files in os.walk(directory_path, topdown=False):
                for file in files:
                    if self.is_cancelled:
                        results["status"] = "cancelled"
                        break
                    
                    file_path = os.path.join(root, file)
                    file_count += 1
                    
                    if self.progress_callback:
                        progress = (file_count / results["total_files"]) * 100
                        self.progress_callback(progress, f"Wiping file {file_count}/{results['total_files']}: {file}")
                    
                    try:
                        file_result = self.wipe_file_secure(file_path, passes)
                        results["file_results"].append(file_result)
                        
                        if file_result["status"] == "success":
                            results["files_wiped"] += 1
                            results["total_size_wiped"] += file_result["original_size"]
                        else:
                            results["files_failed"] += 1
                    
                    except Exception as e:
                        results["files_failed"] += 1
                        results["file_results"].append({
                            "file_path": file_path,
                            "status": "error",
                            "error": str(e)
                        })
                
                # Remove empty directories
                try:
                    if not os.listdir(root):
                        os.rmdir(root)
                except OSError:
                    pass  # Directory not empty or other error
            
            results["end_time"] = time.time()
            if not self.is_cancelled:
                results["status"] = "success"
            
        except Exception as e:
            results["status"] = "error"
            results["error"] = str(e)
            results["end_time"] = time.time()
        
        return results
    
    def wipe_free_space(self, drive_path: str) -> dict:
        """
        Wipe free space on a drive to prevent data recovery
        
        Args:
            drive_path: Path to drive (e.g., 'C:\\')
            
        Returns:
            dict: Wipe operation results
        """
        results = {
            "drive_path": drive_path,
            "free_space_wiped": 0,
            "temp_files_created": [],
            "start_time": time.time(),
            "end_time": None,
            "status": "in_progress"
        }
        
        try:
            usage = psutil.disk_usage(drive_path)
            available_space = usage.free
            
            if available_space < 1024:  # Less than 1KB
                results["status"] = "success"
                results["message"] = "No significant free space to wipe"
                results["end_time"] = time.time()
                return results
            
            # Create temporary files to fill free space
            temp_dir = os.path.join(drive_path, ".secure_wipe_temp")
            os.makedirs(temp_dir, exist_ok=True)
            
            chunk_size = 1024 * 1024  # 1MB chunks
            file_count = 0
            space_filled = 0
            
            while space_filled < available_space * 0.95:  # Fill 95% to avoid system issues
                if self.is_cancelled:
                    results["status"] = "cancelled"
                    break
                
                file_count += 1
                temp_file = os.path.join(temp_dir, f"wipe_temp_{file_count}.tmp")
                results["temp_files_created"].append(temp_file)
                
                try:
                    with open(temp_file, "wb") as f:
                        remaining = min(available_space - space_filled, 100 * 1024 * 1024)  # Max 100MB per file
                        written = 0
                        
                        while written < remaining:
                            if self.is_cancelled:
                                break
                            
                            write_size = min(chunk_size, remaining - written)
                            random_data = self.generate_random_data(write_size)
                            f.write(random_data)
                            written += write_size
                            space_filled += write_size
                            
                            if self.progress_callback:
                                progress = (space_filled / available_space) * 100
                                self.progress_callback(progress, f"Filling free space: {space_filled / (1024*1024):.1f} MB")
                
                except OSError:
                    # Disk full or other error
                    break
            
            # Now securely wipe the temporary files
            for temp_file in results["temp_files_created"]:
                if os.path.exists(temp_file):
                    try:
                        self.wipe_file_secure(temp_file, 1)  # Single pass for free space
                    except:
                        try:
                            os.remove(temp_file)
                        except:
                            pass
            
            # Clean up temp directory
            try:
                os.rmdir(temp_dir)
            except:
                pass
            
            results["free_space_wiped"] = space_filled
            results["end_time"] = time.time()
            results["status"] = "success"
            
        except Exception as e:
            results["status"] = "error"
            results["error"] = str(e)
            results["end_time"] = time.time()
        
        return results


def test_wiper():
    """Test function for the SecureWiper class"""
    wiper = SecureWiper()
    
    # Test getting available drives
    drives = wiper.get_available_drives()
    print("Available drives:")
    for drive in drives:
        print(f"  {drive['device']} - {drive['fstype']} - {drive['total_size'] / (1024**3):.1f} GB")
    
    # Test file wiping (create a test file first)
    test_file = "test_wipe_file.txt"
    with open(test_file, "w") as f:
        f.write("This is test data that should be securely wiped.")
    
    print(f"\nTesting secure file wipe on: {test_file}")
    result = wiper.wipe_file_secure(test_file)
    print(f"Wipe result: {result}")


if __name__ == "__main__":
    test_wiper()