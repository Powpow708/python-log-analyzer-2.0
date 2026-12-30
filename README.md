# Log Analyzer 2.0

## Project Overview

Log Analyzer 2.0 is a Python-based cybersecurity tool designed to analyze authentication logs, identify suspicious login activity, and detect potential brute force attacks.

This project was developed as part of my learning journey towards a Junior Blue Team / SOC Analyst position.

## Features

- Loading and parsing authentication log files
- Validation of log structure, dates, timestamps, and event types
- Counting successful and failed login attempts
- Analysis of failed logins by IP address and username
- Identification of suspicious IP addresses
- Identification of the IP address with the most failed login attempts
- Calculation of failed login percentage
- Brute force detection using a sliding time window
- Exception handling for missing files
- Structured security report


## Detection Rules

### Suspicious IP Addresses

An IP address is flagged as suspicious when it has at least 3 failed login attempts.

### Potential Brute Force Attack

A potential brute force attack is detected when an IP address generates at least 5 failed login attempts within 300 seconds.

The sliding window algorithm sorts timestamps and checks consecutive groups of login attempts, including events occurring across midnight.

## Project Structure

    Log_Analyzer_2.0/
    ├── main.py
    ├── README.md
    └── logs/
        ├── all_invalid.log
        ├── all_success.log
        ├── brute_force.log
        ├── empty.log
        ├── invalid_time.log
        ├── invalid.log
        ├── midnight.log
        ├── sample.log
        └── sliding_window.log

## Requirements

- Python 3
- No external libraries required


## Usage

Open a terminal in the project directory and run:

    python main.py

The default input file is:

    logs/sample.log

To analyze a different log file, change the file path inside the main() function.

## Log Format

Each valid log entry contains:

    DATE TIME IP_ADDRESS USERNAME STATUS

Example:

    2026-12-29 16:30:01 192.168.1.10 admin FAILED

Supported event types:

- SUCCESS
- FAILED


## Testing

The following scenarios were successfully tested manually:

- Standard authentication logs
- Brute force detection and the 300-second boundary
- Sliding window detection
- Events occurring across midnight
- Invalid dates and timestamps
- Empty log files
- Successful logins only
- Missing log files


## Technologies

- Python
- datetime
- sys
- Visual Studio Code


## Skills Practiced

- Modular programming
- Functions, parameters, and return values
- Lists, dictionaries, and tuples
- File handling
- Exception handling
- Data validation
- Security log analysis
- Detection algorithms
- Manual software testing


## Limitations

The analyzer uses a predefined log format and threshold-based detection rules. Detected activity represents potential security threats, not confirmed attacks.

## Future Improvements

- Command-line arguments
- Automated unit testing
- JSON and CSV report export
- Support for real Linux authentication logs
- Additional security detection rules


## Author

Aspiring Blue Team / SOC Analyst developing practical skills in Python, Linux, networking, and cybersecurity.