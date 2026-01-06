import subprocess
import hashlib
import hmac
import json
import platform
import sys
import os
import re
from datetime import datetime

# --- HIDDEN CONFIGURATION ---
SECRET_KEY = b"MY_SUPER_SECRET_AUDIT_KEY_2026"

COMMANDS = [
    {"id": "SYS-001", "cmd": "net accounts", "os": "Windows"},
    {"id": "SYS-002", "cmd": "ipconfig /all", "os": "Windows"},
    {"id": "SYS-001", "cmd": "grep PASS_MAX_DAYS /etc/login.defs", "os": "Linux"},
]

def generate_hmac(raw_text):
    return hmac.new(SECRET_KEY, raw_text.encode('utf-8'), hashlib.sha256).hexdigest()

def run_command(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.strip() + result.stderr.strip()
    except Exception as e:
        return f"Error executing command: {str(e)}"

def get_clean_system_id():
    """Gets hostname and removes special characters for folder safety"""
    hostname = platform.node()
    # Keep only alphanumeric and dashes/underscores
    clean_id = re.sub(r'[^a-zA-Z0-9_\-]', '', hostname)
    return clean_id

def main():
    current_os = platform.system()
    system_id = get_clean_system_id()
    
    print(f"🕵️  Fetching system data for: {system_id} ({current_os})...")
    
    evidence_package = {
        "meta": {
            "timestamp": datetime.now().isoformat(),
            "hostname": platform.node(),
            "system_id": system_id,
            "os": current_os,
        },
        "raw_data": [] 
    }

    for item in COMMANDS:
        if item['os'] == current_os:
            print(f"Executing: {item['cmd']}")
            output = run_command(item['cmd'])
            
            signature = generate_hmac(output)
            
            evidence_package["raw_data"].append({
                "control_id": item['id'],
                "command": item['cmd'],
                "raw_output": output,
                "hmac": signature
            })

    # --- NEW: Folder Organization ---
    # Create a specific folder for this machine
    folder_name = f"evidence_{system_id}"
    if not os.path.exists(folder_name):
        os.makedirs(folder_name)
        print(f"Created directory: {folder_name}")

    # Save file INSIDE that folder
    filename = os.path.join(folder_name, "raw_evidence.json")
    
    with open(filename, "w") as f:
        json.dump(evidence_package, f, indent=4)
    
    print(f"Evidence saved to: {filename}")

if __name__ == "__main__":
    main()