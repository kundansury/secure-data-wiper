"""
Secure Data Wiper - Main Application Entry Point
Simple, user-friendly interface for secure data wiping
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import os
import sys
import time
from pathlib import Path

try:
    from secure_wiper import SecureWiper
    from certificate_generator import CertificateGenerator
except ImportError as e:
    print(f"Error importing modules: {e}")
    print("Make sure this directory contains secure_wiper.py and certificate_generator.py")
    sys.exit(1)


class SecureDataWiperGUI:
    """Main GUI class for the Secure Data Wiper application"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Data Wiper - MVP v1.0")
        self.root.geometry("800x600")
        self.root.configure(bg="#f0f0f0")
        
        # Initialize components
        self.wiper = SecureWiper()
        self.cert_generator = CertificateGenerator()
        self.current_operation = None
        self.wipe_results = None
        self.selected_files = []
        
        # Setup progress callback
        self.wiper.set_progress_callback(self.update_progress)
        
        self.create_widgets()
        self.refresh_drives()
    
    def create_widgets(self):
        """Create and layout all GUI widgets"""
        
        # Main title
        title_frame = tk.Frame(self.root, bg="#f0f0f0")
        title_frame.pack(pady=20)
        
        title_label = tk.Label(
            title_frame, 
            text="🔒 Secure Data Wiper",
            font=("Arial", 24, "bold"),
            fg="#2c3e50",
            bg="#f0f0f0"
        )
        title_label.pack()
        
        subtitle_label = tk.Label(
            title_frame,
            text="NIST SP 800-88 Compliant Data Sanitization",
            font=("Arial", 12, "italic"),
            fg="#7f8c8d",
            bg="#f0f0f0"
        )
        subtitle_label.pack()
        
        # Warning message
        warning_frame = tk.Frame(self.root, bg="#e74c3c", relief="ridge", bd=2)
        warning_frame.pack(fill="x", padx=20, pady=10)
        
        warning_label = tk.Label(
            warning_frame,
            text="⚠️ WARNING: This tool permanently erases data. Use with extreme caution! ⚠️",
            font=("Arial", 12, "bold"),
            fg="white",
            bg="#e74c3c",
            pady=10
        )
        warning_label.pack()
        
        # Main content notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=10)
        
        # Create tabs
        self.create_wipe_tab()
        self.create_certificate_tab()
        self.create_verify_tab()
        
    def create_wipe_tab(self):
        """Create the main wiping interface tab"""
        wipe_frame = ttk.Frame(self.notebook)
        self.notebook.add(wipe_frame, text="Secure Wipe")
        
        # File/Directory selection
        file_frame = ttk.LabelFrame(wipe_frame, text="Select Files/Folders to Wipe", padding=10)
        file_frame.pack(fill="x", pady=10)
        
        file_button_frame = tk.Frame(file_frame)
        file_button_frame.pack(fill="x")
        
        ttk.Button(
            file_button_frame,
            text="Select Files",
            command=self.select_files
        ).pack(side="left", padx=5)
        
        ttk.Button(
            file_button_frame,
            text="Select Folder",
            command=self.select_folder
        ).pack(side="left", padx=5)
        
        self.selected_paths_var = tk.StringVar(value="No files/folders selected")
        tk.Label(
            file_frame, 
            textvariable=self.selected_paths_var,
            wraplength=600,
            justify="left"
        ).pack(anchor="w", pady=5)
        
        # Wipe options
        options_frame = ttk.LabelFrame(wipe_frame, text="Wipe Options", padding=10)
        options_frame.pack(fill="x", pady=10)
        
        tk.Label(options_frame, text="Number of passes:").pack(anchor="w")
        self.passes_var = tk.IntVar(value=3)
        passes_scale = tk.Scale(
            options_frame, 
            from_=1, 
            to=7, 
            orient="horizontal", 
            variable=self.passes_var,
            length=300
        )
        passes_scale.pack(anchor="w", pady=5)
        
        # Progress section
        progress_frame = ttk.LabelFrame(wipe_frame, text="Progress", padding=10)
        progress_frame.pack(fill="both", expand=True, pady=10)
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            progress_frame,
            variable=self.progress_var,
            maximum=100
        )
        self.progress_bar.pack(fill="x", pady=5)
        
        self.status_var = tk.StringVar(value="Ready to start secure wipe...")
        tk.Label(
            progress_frame,
            textvariable=self.status_var,
            wraplength=700,
            justify="left"
        ).pack(anchor="w", pady=5)
        
        # Action buttons
        action_frame = tk.Frame(wipe_frame)
        action_frame.pack(fill="x", pady=10)
        
        self.wipe_button = tk.Button(
            action_frame,
            text="🔥 START SECURE WIPE",
            font=("Arial", 14, "bold"),
            bg="#e74c3c",
            fg="white",
            command=self.start_wipe,
            height=2
        )
        self.wipe_button.pack(side="left", padx=10)
        
        self.cancel_button = tk.Button(
            action_frame,
            text="Cancel",
            font=("Arial", 12),
            command=self.cancel_wipe,
            state="disabled"
        )
        self.cancel_button.pack(side="left", padx=10)
    
    def create_certificate_tab(self):
        """Create the certificate generation/viewing tab"""
        cert_frame = ttk.Frame(self.notebook)
        self.notebook.add(cert_frame, text="Certificate")
        
        # Certificate generation section
        gen_frame = ttk.LabelFrame(cert_frame, text="Generate Certificate", padding=10)
        gen_frame.pack(fill="x", pady=10)
        
        tk.Label(
            gen_frame, 
            text="Certificate will be automatically generated after successful wipe operation."
        ).pack(anchor="w")
        
        cert_button_frame = tk.Frame(gen_frame)
        cert_button_frame.pack(fill="x", pady=10)
        
        self.json_cert_button = tk.Button(
            cert_button_frame,
            text="Generate JSON Certificate",
            command=self.generate_json_certificate,
            state="disabled"
        )
        self.json_cert_button.pack(side="left", padx=5)
        
        self.pdf_cert_button = tk.Button(
            cert_button_frame,
            text="Generate PDF Certificate",
            command=self.generate_pdf_certificate,
            state="disabled"
        )
        self.pdf_cert_button.pack(side="left", padx=5)
        
        # Certificate display
        display_frame = ttk.LabelFrame(cert_frame, text="Certificate Details", padding=10)
        display_frame.pack(fill="both", expand=True, pady=10)
        
        self.cert_text = scrolledtext.ScrolledText(
            display_frame,
            wrap=tk.WORD,
            height=15,
            font=("Courier", 9)
        )
        self.cert_text.pack(fill="both", expand=True)
        
        self.cert_text.insert(tk.END, "No certificate data available. Perform a wipe operation first.")
        self.cert_text.config(state="disabled")
    
    def create_verify_tab(self):
        """Create the certificate verification tab"""
        verify_frame = ttk.Frame(self.notebook)
        self.notebook.add(verify_frame, text="Verify Certificate")
        
        # File selection
        select_frame = ttk.LabelFrame(verify_frame, text="Select Certificate", padding=10)
        select_frame.pack(fill="x", pady=10)
        
        select_button_frame = tk.Frame(select_frame)
        select_button_frame.pack(fill="x")
        
        ttk.Button(
            select_button_frame,
            text="Select Certificate File",
            command=self.select_certificate_file
        ).pack(side="left", padx=5)
        
        self.cert_file_var = tk.StringVar(value="No certificate file selected")
        tk.Label(
            select_frame,
            textvariable=self.cert_file_var,
            wraplength=600
        ).pack(anchor="w", pady=5)
        
        ttk.Button(
            select_frame,
            text="Verify Certificate",
            command=self.verify_certificate
        ).pack(pady=10)
        
        # Verification results
        results_frame = ttk.LabelFrame(verify_frame, text="Verification Results", padding=10)
        results_frame.pack(fill="both", expand=True, pady=10)
        
        self.verify_text = scrolledtext.ScrolledText(
            results_frame,
            wrap=tk.WORD,
            height=15,
            font=("Courier", 10)
        )
        self.verify_text.pack(fill="both", expand=True)
        
        self.verify_text.insert(tk.END, "Select a certificate file to verify its authenticity.")
        self.verify_text.config(state="disabled")
    
    def refresh_drives(self):
        """Refresh the list of available drives"""
        try:
            drives = self.wiper.get_available_drives()
            print(f"Found {len(drives)} drives:")
            for drive in drives:
                print(f"  {drive['device']} - {drive['fstype']} - {drive['total_size'] / (1024**3):.1f} GB")
        except Exception as e:
            print(f"Error refreshing drives: {e}")
    
    def select_files(self):
        """Select individual files for wiping"""
        files = filedialog.askopenfilenames(
            title="Select files to securely wipe",
            filetypes=[("All files", "*.*")]
        )
        if files:
            self.selected_files = list(files)
            file_names = [os.path.basename(f) for f in files[:3]]
            display_text = f"Selected {len(files)} files: {', '.join(file_names)}"
            if len(files) > 3:
                display_text += "..."
            self.selected_paths_var.set(display_text)
    
    def select_folder(self):
        """Select a folder for wiping"""
        folder = filedialog.askdirectory(title="Select folder to securely wipe")
        if folder:
            self.selected_files = [folder]
            self.selected_paths_var.set(f"Selected folder: {folder}")
    
    def select_certificate_file(self):
        """Select a certificate file for verification"""
        cert_file = filedialog.askopenfilename(
            title="Select certificate file",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        if cert_file:
            self.cert_file_var.set(cert_file)
    
    def update_progress(self, progress, status):
        """Update progress bar and status (called from wiper thread)"""
        # Schedule GUI update on main thread
        self.root.after(0, lambda: self._update_progress_gui(progress, status))
    
    def _update_progress_gui(self, progress, status):
        """Actually update the GUI (runs on main thread)"""
        self.progress_var.set(progress)
        self.status_var.set(status)
        self.root.update_idletasks()
    
    def start_wipe(self):
        """Start the secure wipe operation"""
        # Validate selection
        if not self.selected_files:
            messagebox.showerror("Error", "Please select files or a folder to wipe.")
            return
        
        # Confirmation dialog
        target = f"{len(self.selected_files)} selected item(s)"
        
        confirm = messagebox.askyesno(
            "Confirm Secure Wipe",
            f"Are you absolutely sure you want to permanently erase {target}?\n\n"
            "This action cannot be undone!\n\n"
            "All data will be irreversibly destroyed.",
            icon="warning"
        )
        
        if not confirm:
            return
        
        # Final confirmation
        final_confirm = messagebox.askyesno(
            "FINAL WARNING",
            "LAST CHANCE TO CANCEL!\n\n"
            f"You are about to PERMANENTLY DESTROY all data in {target}.\n\n"
            "Click 'Yes' to proceed or 'No' to cancel.",
            icon="warning"
        )
        
        if not final_confirm:
            return
        
        # Reset progress and start operation
        self.progress_var.set(0)
        self.status_var.set("Starting secure wipe operation...")
        self.wipe_button.config(state="disabled")
        self.cancel_button.config(state="normal")
        
        # Start wipe in separate thread
        self.current_operation = threading.Thread(target=self._perform_wipe)
        self.current_operation.daemon = True
        self.current_operation.start()
    
    def _perform_wipe(self):
        """Perform the actual wipe operation (runs in separate thread)"""
        try:
            passes = self.passes_var.get()
            
            if len(self.selected_files) == 1 and os.path.isdir(self.selected_files[0]):
                # Wipe directory
                self.wipe_results = self.wiper.wipe_directory_secure(self.selected_files[0], passes)
            
            elif len(self.selected_files) == 1:
                # Wipe single file
                self.wipe_results = self.wiper.wipe_file_secure(self.selected_files[0], passes)
            
            else:
                # Wipe multiple files
                self.wipe_results = {
                    "operation_type": "Multiple Files",
                    "total_files": len(self.selected_files),
                    "files_wiped": 0,
                    "files_failed": 0,
                    "file_results": [],
                    "start_time": time.time(),
                    "status": "in_progress"
                }
                
                for i, file_path in enumerate(self.selected_files):
                    if self.wiper.is_cancelled:
                        break
                    
                    progress = (i / len(self.selected_files)) * 100
                    self.update_progress(progress, f"Wiping file {i+1}/{len(self.selected_files)}: {os.path.basename(file_path)}")
                    
                    result = self.wiper.wipe_file_secure(file_path, passes)
                    self.wipe_results["file_results"].append(result)
                    
                    if result["status"] == "success":
                        self.wipe_results["files_wiped"] += 1
                    else:
                        self.wipe_results["files_failed"] += 1
                
                self.wipe_results["end_time"] = time.time()
                self.wipe_results["status"] = "success" if not self.wiper.is_cancelled else "cancelled"
            
            # Update GUI on completion
            if self.wipe_results["status"] == "success":
                self.root.after(0, self._on_wipe_complete)
            else:
                self.root.after(0, self._on_wipe_cancelled)
                
        except Exception as e:
            self.root.after(0, lambda: self._on_wipe_error(str(e)))
    
    def _on_wipe_complete(self):
        """Handle successful wipe completion"""
        self.progress_var.set(100)
        self.status_var.set("Secure wipe completed successfully!")
        self.wipe_button.config(state="normal")
        self.cancel_button.config(state="disabled")
        
        # Enable certificate generation buttons
        self.json_cert_button.config(state="normal")
        self.pdf_cert_button.config(state="normal")
        
        # Show completion message
        messagebox.showinfo(
            "Wipe Complete",
            "Secure wipe operation completed successfully!\n\n"
            "You can now generate a certificate as proof of data sanitization."
        )
        
        # Switch to certificate tab and show results
        self.notebook.select(1)
        self._display_certificate_preview()
    
    def _on_wipe_cancelled(self):
        """Handle cancelled wipe operation"""
        self.status_var.set("Wipe operation was cancelled.")
        self.wipe_button.config(state="normal")
        self.cancel_button.config(state="disabled")
        self.wiper.is_cancelled = False  # Reset for next operation
        
        messagebox.showwarning("Cancelled", "Wipe operation was cancelled by user.")
    
    def _on_wipe_error(self, error_msg):
        """Handle wipe operation error"""
        self.status_var.set(f"Error: {error_msg}")
        self.wipe_button.config(state="normal")
        self.cancel_button.config(state="disabled")
        
        messagebox.showerror("Error", f"Wipe operation failed:\n{error_msg}")
    
    def cancel_wipe(self):
        """Cancel the current wipe operation"""
        if self.current_operation and self.current_operation.is_alive():
            self.wiper.cancel_operation()
            self.status_var.set("Cancelling operation...")
    
    def generate_json_certificate(self):
        """Generate JSON certificate"""
        if not self.wipe_results:
            messagebox.showerror("Error", "No wipe results available. Perform a wipe operation first.")
            return
        
        try:
            cert_path = self.cert_generator.generate_json_certificate(self.wipe_results)
            messagebox.showinfo("Success", f"JSON certificate saved to:\n{cert_path}")
            
            # Ask if user wants to open the file location
            if messagebox.askyesno("Open Location", "Would you like to open the file location?"):
                os.startfile(os.path.dirname(os.path.abspath(cert_path)))
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate certificate:\n{e}")
    
    def generate_pdf_certificate(self):
        """Generate PDF certificate"""
        if not self.wipe_results:
            messagebox.showerror("Error", "No wipe results available. Perform a wipe operation first.")
            return
        
        try:
            cert_path = self.cert_generator.generate_pdf_certificate(self.wipe_results)
            messagebox.showinfo("Success", f"PDF certificate saved to:\n{cert_path}")
            
            # Ask if user wants to open the file location
            if messagebox.askyesno("Open Location", "Would you like to open the file location?"):
                os.startfile(os.path.dirname(os.path.abspath(cert_path)))
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate certificate:\n{e}")
    
    def _display_certificate_preview(self):
        """Display certificate preview in the text area"""
        if not self.wipe_results:
            return
        
        try:
            cert_data = self.cert_generator.create_certificate_data(self.wipe_results)
            
            self.cert_text.config(state="normal")
            self.cert_text.delete(1.0, tk.END)
            
            # Format the certificate data for display
            cert_preview = "=== CERTIFICATE PREVIEW ===\n\n"
            
            cert_info = cert_data["certificate_info"]
            cert_preview += f"Certificate ID: {cert_info['id']}\n"
            cert_preview += f"Issued: {cert_info['issued_at']}\n"
            cert_preview += f"Standard: {cert_info['standard_compliance']}\n\n"
            
            op_info = cert_data["wipe_operation"]
            cert_preview += f"Operation: {op_info['operation_type']}\n"
            cert_preview += f"Target: {op_info['target_path']}\n"
            cert_preview += f"Status: {op_info['status']}\n"
            cert_preview += f"Duration: {op_info['duration_seconds']} seconds\n\n"
            
            stats = cert_data["statistics"]
            cert_preview += f"Files Processed: {stats['total_files_processed']}\n"
            cert_preview += f"Successfully Wiped: {stats['files_successfully_wiped']}\n"
            cert_preview += f"Failed: {stats['files_failed']}\n"
            cert_preview += f"Data Size: {stats['total_data_size_mb']} MB\n\n"
            
            san_details = cert_data["sanitization_details"]
            cert_preview += f"Method: {san_details['method']}\n"
            cert_preview += f"Passes: {san_details['passes_completed']}\n"
            cert_preview += f"Patterns: {', '.join(san_details['patterns_used'])}\n"
            cert_preview += f"NIST Compliant: {'Yes' if san_details['nist_compliant'] else 'No'}\n\n"
            
            cert_preview += "Use the buttons above to generate full certificates (JSON/PDF)"
            
            self.cert_text.insert(tk.END, cert_preview)
            self.cert_text.config(state="disabled")
            
        except Exception as e:
            self.cert_text.config(state="normal")
            self.cert_text.delete(1.0, tk.END)
            self.cert_text.insert(tk.END, f"Error displaying certificate preview:\n{e}")
            self.cert_text.config(state="disabled")
    
    def verify_certificate(self):
        """Verify the selected certificate"""
        cert_file = self.cert_file_var.get()
        
        if cert_file == "No certificate file selected":
            messagebox.showerror("Error", "Please select a certificate file first.")
            return
        
        if not os.path.exists(cert_file):
            messagebox.showerror("Error", "Certificate file not found.")
            return
        
        try:
            verification_result = self.cert_generator.verify_certificate(cert_file)
            
            self.verify_text.config(state="normal")
            self.verify_text.delete(1.0, tk.END)
            
            verify_output = "=== CERTIFICATE VERIFICATION RESULTS ===\n\n"
            verify_output += f"File: {cert_file}\n\n"
            
            if verification_result['valid'] is True:
                verify_output += "✅ CERTIFICATE IS VALID AND AUTHENTIC\n\n"
                verify_output += f"Certificate ID: {verification_result['certificate_id']}\n"
                verify_output += f"Issued: {verification_result['issued_at']}\n"
                verify_output += f"Operation: {verification_result['operation_type']}\n"
                verify_output += f"Verification Method: {verification_result['verification_method']}\n"
            elif verification_result['valid'] is False:
                verify_output += "❌ CERTIFICATE VALIDATION FAILED\n\n"
                verify_output += f"Reason: {verification_result['reason']}\n"
                if 'signature_status' in verification_result:
                    verify_output += f"Signature Status: {verification_result['signature_status']}\n"
            else:
                verify_output += "⚠️ CERTIFICATE VALIDATION INCONCLUSIVE\n\n"
                verify_output += f"Reason: {verification_result['reason']}\n"
                if 'basic_validation' in verification_result:
                    verify_output += f"Basic Validation: {verification_result['basic_validation']}\n"
            
            self.verify_text.insert(tk.END, verify_output)
            self.verify_text.config(state="disabled")
            
        except Exception as e:
            self.verify_text.config(state="normal")
            self.verify_text.delete(1.0, tk.END)
            self.verify_text.insert(tk.END, f"Error verifying certificate:\n{e}")
            self.verify_text.config(state="disabled")


def main():
    """Main entry point"""
    print("Starting Secure Data Wiper MVP...")
    
    root = tk.Tk()
    app = SecureDataWiperGUI(root)
    
    # Center the window
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f"{width}x{height}+{x}+{y}")
    
    print("GUI initialized. Starting main loop...")
    root.mainloop()


if __name__ == "__main__":
    main()