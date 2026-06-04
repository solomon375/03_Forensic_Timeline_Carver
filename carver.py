import os
from datetime import datetime

def parse_log_file(filepath, target_year, ioc_list):
    """
    Ingests a raw Linux syslog file, mathematically sorts the events chronologically,
    and cross-references the data against a list of Indicators of Compromise (IoCs).
    """
    timeline = []

    # Open and ingest the target log file
    with open(filepath, 'r') as file:
        for line in file:
            timestamp_str = line[:15]
            event = line[16:].strip() 

            try:
                # Convert string to datetime object and explicitly set the incident year
                real_time = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
                real_time = real_time.replace(year=target_year)
                
                timeline.append((real_time, event))
                
            except ValueError:
                # Silently skip lines that do not match the expected timestamp format
                continue

    # Sort the timeline chronologically
    timeline.sort()
    
    print("--- FORENSIC TIMELINE REBUILT ---")
    
    # Analyze and output the sorted timeline
    for entry in timeline:
        time_obj = entry[0]
        event_text = entry[1]
        
        is_malicious = False
        
        # Cross-reference event text with Threat Intelligence keywords
        for word in ioc_list:
            if word in event_text:
                is_malicious = True
                break 

        # Format terminal output
        if is_malicious:
            print(f"\033[91m[ALERT] [{time_obj}] -> {event_text}\033[0m")
        else:
            print(f"[{time_obj}] -> {event_text}")


# --- EXECUTION ---

# Define Indicators of Compromise (IoCs)
threat_keywords = ["Malware", "deleted", "root"]

# Execute the forensic analysis against the target evidence file
parse_log_file("messy_logs.txt", 2026, threat_keywords)
