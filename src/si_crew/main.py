#!/usr/bin/env python
import sys
import warnings
import os

from si_crew.crew import SiCrew

warnings.filterwarnings("ignore", category=SyntaxWarning, module="pysbd")

def get_email_inputs():
    """
    Get the email details to analyze. Falls back to a default suspicious phishing email
    if no custom file path is provided in command line arguments.
    """
    # Un singur dicționar care respectă la milimetru structura bazei de date (21 de coloane)
    # email_test_unificat = {
    #     'sample_id': 207812,
    #     'sha256': '72b09a15c3289045b1442c288b2571a48f48d8dc9724c431011e2d1707aa85935',
    #     'label_int': 1,
    #     'label_str': 'phishing',
    #     'timestamp': None,
    #     'email_source_file': 'Nazario.csv',
    #     
    #     # Textul brut folosit de modele
    #     'email_sender': 'PayPal Security Center <support@paypa1-security-verification.com>',
    #     'email_receiver': 'jose@monkey.org',
    #     'email_date': 'Tue, 02 Jun 2026 12:30:15 +0000',
    #     'email_subject': 'URGENT: Suspicious activity detected on your account!',
    #     
    #     # Flag-uri tehnice stocate ca stringuri '1' sau '0' (așa cum apar în dataset)
    #     'email_urls_flag': '1', 
    #     'email_has_header': '1',
    #     
    #     # Coloane structurale cheie generate de cercetători
    #     'email_id_source': 'PayPal Security Center <support@paypa1-security-verification.com>||URGENT: Suspicious activity detected on your account!',
    #     'flag_timestamp_missing': True,
    #     'hash_type': 'sha256',
    #     'feature_fingerprint_sha256': 'e050b89566b2429578f610bb8b4f78014a7109ba629f5ac7cdd5e9d2c4955102',
    #     
    #     # Metadate administrative de dedublare
    #     '_group_key': 'PayPal Security Center <support@paypa1-security-verification.com>||URGENT: Suspicious activity detected on your account!',
    #     '_group_key_type': 'url_norm',
    #     '_is_duplicate_group': True,
    #     '_keep_row': True,
    #     '_dedup_reason': 'kept_first_in_group'
    # }

    if 'email_test_unificat' in locals():
        inputs = email_test_unificat
    else:
        inputs = {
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
            'email_files': None,
            'email_headers': 'Delivered-To: victim@example.com\nReceived: from mail.paypal.com (151.101.1.140)\nFrom: PayPal <service@paypal.com>'
        }
        
        # If the user passes a file path as an argument, try to load it
        if len(sys.argv) > 1:
            file_path = sys.argv[1]
            if os.path.exists(file_path):
                try:
                    import json
                    with open(file_path, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        if isinstance(data, dict):
                            for key in inputs.keys():
                                if key in data:
                                    inputs[key] = data[key]
                            print(f"Loaded custom email JSON data from: {file_path}")
                            return inputs
                except Exception:
                    pass

                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        inputs['email_body'] = f.read()
                        inputs['email_date'] = 'N/A'
                        inputs['email_sender'] = 'N/A'
                        inputs['email_subject'] = 'N/A'
                        inputs['email_files'] = 'N/A'
                        inputs['email_headers'] = 'N/A'
                        print(f"Loaded raw email body from: {file_path}")
                except Exception as e:
                    print(f"Warning: Could not read custom file, using default test email. Error: {e}")

    # Ensure all keys expected by the task are present to avoid KeyErrors
    for key in ['email_date', 'email_sender', 'email_subject', 'email_body', 'email_files', 'email_headers']:
        if key not in inputs:
            inputs[key] = "Not Provided"

    return inputs

def run():
    """
    Run the crew.
    """
    inputs = get_email_inputs()
    try:
        SiCrew().crew().kickoff(inputs=inputs)
    except Exception as e:
        raise Exception(f"An error occurred while running the crew: {e}")

if __name__ == "__main__":
    run()
