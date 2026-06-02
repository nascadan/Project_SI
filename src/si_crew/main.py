#!/usr/bin/env python
import sys
import warnings
import os
import json

from si_crew.crew import SiCrew

warnings.filterwarnings("ignore", category=SyntaxWarning, module="pysbd")

def get_all_test_inputs():
    """
    Returns the three distinct test cases:
    1. Benign Email (PayPal legitimate security alert)
    2. Phishing Email (PayPal fake account restriction)
    3. Database Record (Unified 21-column Phishing Test)
    """
    # 1. Benign Email (PayPal legitimate security alert)
    email_benign = {
        'email_date': '2026-06-02 09:15:30 UTC',
        'email_sender': 'PayPal <service@paypal.com>',
        'email_subject': 'Security alert: New login detected',
        'email_body': (
            "Hello John Doe,\n\n"
            "A new login was detected on your PayPal account from a device or location "
            "you don't typically use.\n\n"
            "Details:\n"
            "- Device: Chrome Browser (Windows)\n"
            "- Location: Cluj-Napoca, Romania\n"
            "- Time: June 2, 2026, 09:14 UTC\n\n"
            "If this was you, no further action is required. Your account remains secure.\n\n"
            "If this wasn't you, please open a new browser window, navigate directly to "
            "PayPal.com, log in to your dashboard, and update your security settings "
            "immediately to protect your account.\n\n"
            "Thank you,\n"
            "PayPal"
        ),
        'email_files': 'None',
        'email_headers': 'Delivered-To: victim@example.com\nReceived: from mail.paypal.com (151.101.1.140)\nFrom: PayPal <service@paypal.com>'
    }

    # 2. Phishing Email (PayPal fake account restriction)
    email_phishing = {
        'email_date': '2026-06-01 23:30:15 UTC',
        'email_sender': 'PayPal Security Center <support@paypa1-security-verification.com>',
        'email_subject': 'URGENT: Suspicious activity detected on your account!',
        'email_body': (
            "Dear Customer,\n\n"
            "We detected unauthorized login attempts to your account from an unknown IP address. "
            "For your security, your account has been temporarily restricted.\n\n"
            "Please restore your access immediately by verifying your identity at the link below:\n\n"
            "http://paypa1-security-verification.com/restore-access/login.php\n\n"
            "If you do not verify your identity within 24 hours, your account will be permanently closed.\n\n"
            "Thank you for choosing PayPal,\n"
            "PayPal Support Team"
        ),
        'email_files': 'security_check.pdf.exe',
        'email_headers': 'Delivered-To: victim@example.com\nReceived: from mail.paypa1-security-verification.com (192.0.2.45)\nFrom: PayPal Security Center <support@paypa1-security-verification.com>'
    }

    # 3. Database Record (Unified 21-column Phishing Test)
    email_test_unificat = {
        'sample_id': 207812,
        'sha256': '72b09a15c3289045b1442c288b2571a48f48d8dc9724c431011e2d1707aa85935',
        'label_int': 1,
        'label_str': 'phishing',
        'timestamp': None,
        'email_source_file': 'Nazario.csv',
        
        # Textul brut folosit de modele
        'email_sender': 'PayPal Security Center <support@paypa1-security-verification.com>',
        'email_receiver': 'jose@monkey.org',
        'email_date': 'Tue, 02 Jun 2026 12:30:15 +0000',
        'email_subject': 'URGENT: Suspicious activity detected on your account!',
        
        # Flag-uri tehnice stocate ca stringuri '1' sau '0' (așa cum apar în dataset)
        'email_urls_flag': '1', 
        'email_has_header': '1',
        
        # Coloane structurale cheie generate de cercetători
        'email_id_source': 'PayPal Security Center <support@paypa1-security-verification.com>||URGENT: Suspicious activity detected on your account!',
        'flag_timestamp_missing': True,
        'hash_type': 'sha256',
        'feature_fingerprint_sha256': 'e050b89566b2429578f610bb8b4f78014a7109ba629f5ac7cdd5e9d2c4955102',
        
        # Metadate administrative de dedublare
        '_group_key': 'PayPal Security Center <support@paypa1-security-verification.com>||URGENT: Suspicious activity detected on your account!',
        '_group_key_type': 'url_norm',
        '_is_duplicate_group': True,
        '_keep_row': True,
        '_dedup_reason': 'kept_first_in_group'
    }

    # Helper function to sanitize any inputs dictionary
    def sanitize(d):
        d_copy = d.copy()
        for key in ['email_date', 'email_sender', 'email_subject', 'email_body', 'email_files', 'email_headers']:
            if key not in d_copy or d_copy[key] is None:
                d_copy[key] = "Not Provided"
        return d_copy

    return [
        {"name": "1. Benign Email (PayPal Security Alert)", "data": sanitize(email_benign)},
        {"name": "2. Phishing Email (PayPal Fake Account Restriction)", "data": sanitize(email_phishing)},
        {"name": "3. Database Record (Unified 21-column Phishing Test)", "data": sanitize(email_test_unificat)}
    ]

def run():
    """
    Run the crew.
    """
    # If the user passes a file path as an argument, run that specific file
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
        if os.path.exists(file_path):
            inputs = {
                'email_date': 'N/A',
                'email_sender': 'N/A',
                'email_subject': 'N/A',
                'email_body': 'N/A',
                'email_files': 'N/A',
                'email_headers': 'N/A'
            }
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        inputs.update(data)
                        print(f"Loaded custom email JSON data from: {file_path}")
            except Exception:
                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        inputs['email_body'] = f.read()
                        print(f"Loaded raw email body from: {file_path}")
                except Exception as e:
                    print(f"Error reading file: {e}")
                    sys.exit(1)
            
            # Sanitize
            for key in ['email_date', 'email_sender', 'email_subject', 'email_body', 'email_files', 'email_headers']:
                if key not in inputs or inputs[key] is None:
                    inputs[key] = "Not Provided"

            print(f"\n==================================================")
            print(f"RUNNING ANALYSIS ON CUSTOM FILE: {file_path}")
            print(f"==================================================")
            try:
                result = SiCrew().crew().kickoff(inputs=inputs)
                print(f"\nVERDICT: {result}\n")
            except Exception as e:
                raise Exception(f"An error occurred while running the crew: {e}")
            return

    # Fallback/Default: Run all three test cases sequentially
    test_cases = get_all_test_inputs()
    print(f"\n==================================================")
    print(f"RUNNING ALL 3 TEST INPUTS SEQUENTIALLY")
    print(f"==================================================")
    
    results = []
    for case in test_cases:
        print(f"\n>>> Running Case: {case['name']}...")
        try:
            result = SiCrew().crew().kickoff(inputs=case['data'])
            results.append((case['name'], result))
        except Exception as e:
            print(f"Error running case {case['name']}: {e}")
            results.append((case['name'], f"ERROR: {e}"))
            
    print(f"\n==================================================")
    print(f"SUMMARY OF ALL RUNS")
    print(f"==================================================")
    for name, res in results:
        # Get the last line of the output as the verdict
        verdict = str(res).strip().split('\n')[-1].strip()
        print(f"- {name}: Verdict = {verdict}")
    print(f"==================================================\n")

if __name__ == "__main__":
    run()
