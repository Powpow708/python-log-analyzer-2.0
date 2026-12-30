from datetime import datetime
import sys


# Load raw log entries from a file
def load_logs(file_path):
    loading_logs = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for log in file:
                clean_line = log.strip()
                loading_logs.append(clean_line)
    # Handle missing log files            
    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return None
    
    return loading_logs


# Parse and validate log entries
def parse_logs(result):
    parse_log = []
    for log in result:
        parts = log.split()
        # Skip entries with an invalid number of fields
        if len(parts) != 5:
            continue
        date, time, ip, user, event = parts
        # Skip unsupported event types
        if event != "FAILED" and event != "SUCCESS":
            continue
        # Validate date and time
        try:
            datetime.strptime(
                f"{date} {time}", "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            continue
        parse_log.append((date, time, ip, user, event))
    return parse_log


# Count log entries by event type
def count_events(result_parse):
    count_event = {}
    for date, time, ip, user, event in result_parse:
        count_event[event] = count_event.get(event, 0) + 1
    return count_event


# Count failed login attempts by IP address
def count_failed_by_ip(result_parse):
    failed_count = {}
    for date, time, ip, user, event in result_parse:
        if event == "FAILED":
            failed_count[ip] = failed_count.get(ip, 0) + 1
    return failed_count


# Count failed login attempts by username
def count_failed_by_user(result_parse):
    failed_by_user = {}
    for date, time, ip, user, event in result_parse:
        if event == "FAILED":
            failed_by_user[user] = failed_by_user.get(user, 0) + 1
    return failed_by_user


# Identify IP addresses that meet or exceed the failed login threshold
def detect_suspicious_ips(result_failed_count, limit):
    suspicious = {}
    for ip, count in result_failed_count.items():
        if count >= limit:
            suspicious[ip] = count
    return suspicious


# Find the IP address with the most failed login attempts
def find_top_ip(result_failed_count):
    max_ip = None
    max_count = 0
    for ip, count in result_failed_count.items():
        if max_ip is None or count > max_count:
            max_count = count
            max_ip = ip
    return max_ip, max_count


# Calculate the percentage of failed login attempts
def calculate_failed_percentage(result_count, result_parse):
    events = len(result_parse)
    # Prevent division by zero
    if events == 0:
        return None
    failed_count = result_count.get("FAILED", 0)
    percentage = (failed_count / events) * 100
    return percentage


# Detect potential brute force attacks using a sliding time window
def detect_brute_force(result_parse):
    failed_times = {}
    brute_force_ips = {}
    # Collect failed login timestamps by IP address
    for date, time, ip, user, event in result_parse:
        if event == "FAILED":
            if ip not in failed_times:
                failed_times[ip] = []
            timestamp = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")
            failed_times[ip].append(timestamp)
    for ip, times in failed_times.items(): 
        # Sort timestamps in chronological order
        times.sort()
        # Skip IP addresses with fewer than five failed attempts
        if len(times) < 5:
            continue
        # Check for five failed attempts within 300 seconds
        for i in range(len(times)- 4):    
            difference = (times[i + 4] - times[i]).total_seconds()
            if difference <= 300:
                brute_force_ips[ip] = difference
                # Stop after the first matching window for this IP
                break
    return brute_force_ips


# Generate a summary report of the log analysis
def generate_report(result, result_parse, result_count, percentage, result_suspicious, top_ip, top_count, result_failed_user, result_brute_force):
    # Calculate total, valid and invalid log counts
    total_count = len(result)
    valid_count = len(result_parse)
    invalid_count = total_count - valid_count
    print("\n===== LOG ANALYZER 2.0 =====")
    print(f"Celkový počet logů: {total_count}")
    print(f"Platné logy: {valid_count}")
    print(f"Neplatné logy: {invalid_count}")

    # Display login statistics
    print("\n===== STATISTIKA PŘIHLÁŠENÍ =====")
    success_count = result_count.get("SUCCESS", 0)
    failed_count = result_count.get("FAILED", 0)

    print(f"Úspěšná přihlášení: {success_count}")
    print(f"Neúspěšná přihlášení: {failed_count}")
    if percentage is None:
        print("Podíl neúspěšných přihlášení: N/A")
    else:
        print(f"Podíl neúspěšných přihlášení: {percentage:.2f}%")

    # Display suspicious IP addresses    
    print("\n===== PODEZŘELÉ IP ADRESY =====")

    if not result_suspicious:
        print("Nebyly nalezeny podezřelé IP adresy.")
    else:
        for ip, count in result_suspicious.items():
            print(f"{ip} - {count} neúspěšných přihlášení")

    # Display the IP address with the most failed login attempts        
    print("\n===== IP S NEJVÍCE NEÚSPĚŠNÝMI PŘIHLÁŠENÍMI =====")

    if top_ip is None:
        print("Žádná neúspěšná přihlášení.")
    else:
        print(f"IP adresa: {top_ip}")
        print(f"Počet neúspěšných přihlášení: {top_count}")

    # Display failed login attempts by username
    print("\n===== NEÚSPĚŠNÁ PŘIHLÁŠENÍ PODLE UŽIVATELŮ =====")

    if not result_failed_user:
        print("Žádná neúspěšná přihlášení.")
    else:
        for user, count in result_failed_user.items():
            print(f"{user} - počet neúspěšných přihlášení: {count}")

    # Display potential brute force attacks        
    print("\n===== DETEKCE BRUTE FORCE =====")

    if not result_brute_force:
        print("Nebyl detekován potenciální brute force útok.")
    else:
        for ip, seconds in result_brute_force.items():
            print(f"VAROVÁNÍ: Potenciální brute force útok z IP: {ip}")
            print(f"5 neúspěšných přihlášení za {seconds:.0f} sekund.") 


# Coordinate the log analysis workflow
def main():
    result = load_logs("logs/sample.log")

    # Exit if the log file could not be loaded
    if result is None:
        sys.exit(1)

    # Parse logs and perform security analysis
    result_parse = parse_logs(result)
    result_count = count_events(result_parse)
    result_failed_count = count_failed_by_ip(result_parse)
    result_failed_user = count_failed_by_user(result_parse)
    result_suspicious = detect_suspicious_ips(result_failed_count, 3)
    ip, count = find_top_ip(result_failed_count)
    percentage = calculate_failed_percentage(result_count, result_parse) 
    result_brute_force = detect_brute_force(result_parse)

    # Display the final analysis report
    generate_report(result, result_parse, result_count, percentage, result_suspicious, ip, count, result_failed_user, result_brute_force)


if __name__ == "__main__":
    main()

    


