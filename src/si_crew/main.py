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
    inputs = {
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
                # Treat as raw text if JSON parsing fails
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
