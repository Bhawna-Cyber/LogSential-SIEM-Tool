import re
import json
import os
from datetime import datetime

class BaseParser:
    def parse(self, line):
        """Parses a raw log string and returns a dictionary with normalized SIEM fields."""
        raise NotImplementedError("Subclasses must implement parse()")

class CustomParser(BaseParser):
    """Parses our original LogSential format: [Timestamp] IP Event Message"""
    def __init__(self):
        self.pattern = re.compile(r'\[(.*?)\]\s+(\d+\.\d+\.\d+\.\d+)\s+(\w+)\s+(.*)')

    def parse(self, line):
        match = self.pattern.match(line)
        if match:
            timestamp_str, ip, event_type, message = match.groups()
            try:
                timestamp = datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
                return {'timestamp': timestamp, 'ip': ip, 'event_type': event_type, 'message': message}
            except ValueError:
                pass
        return None

class SyslogParser(BaseParser):
    """Parses typical Linux Syslog e.g., Oct 11 22:14:15 servername sshd[1234]: Failed password for root from 192.168.1.1"""
    def __init__(self):
        self.pattern = re.compile(r'([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([^:]+):\s+(.*)')
        self.ip_pattern = re.compile(r'(\d+\.\d+\.\d+\.\d+)')

    def parse(self, line):
        match = self.pattern.match(line)
        if match:
            ts_str, process, msg = match.groups()
            
            # Extract IP from message if exists, otherwise default
            ip_match = self.ip_pattern.search(msg)
            ip = ip_match.group(1) if ip_match else "0.0.0.0"
            
            # Synthesize event type based on process/message
            event_type = "SYSLOG_EVENT"
            if "sshd" in process.lower() and "failed" in msg.lower():
                event_type = "LOGIN_FAILED"
            elif "sshd" in process.lower() and "accepted" in msg.lower():
                event_type = "LOGIN_SUCCESS"
                
            try:
                # Syslog lacks the year, so append current year
                current_year = datetime.now().year
                ts_str_full = f"{current_year} {ts_str}"
                timestamp = datetime.strptime(ts_str_full, '%Y %b %d %H:%M:%S')
                return {'timestamp': timestamp, 'ip': ip, 'event_type': event_type, 'message': msg}
            except ValueError:
                pass
        return None

class ApacheParser(BaseParser):
    """Parses Apache/Nginx combined access log format."""
    def __init__(self):
        self.pattern = re.compile(r'^(\d+\.\d+\.\d+\.\d+)\s+-\s+-\s+\[(.*?)\]\s+"(.*?)"\s+(\d+)\s+(\d+)')

    def parse(self, line):
        match = self.pattern.match(line)
        if match:
            ip, ts_str, request, status, size = match.groups()
            
            # Event type becomes the HTTP status code mapped to an action
            event_type = f"HTTP_{status}"
            
            try:
                # Example timestamp: 10/Oct/2000:13:55:36 -0700
                ts_clean = ts_str.split(' ')[0] # strip timezone
                timestamp = datetime.strptime(ts_clean, '%d/%b/%Y:%H:%M:%S')
                return {'timestamp': timestamp, 'ip': ip, 'event_type': event_type, 'message': request}
            except ValueError:
                pass
        return None

class JsonParser(BaseParser):
    """Parses application-specific JSON logs."""
    def parse(self, line):
        try:
            data = json.loads(line)
            ip = data.get('ip') or data.get('source_ip') or "0.0.0.0"
            event_type = data.get('event_type') or data.get('action') or "JSON_EVENT"
            message = data.get('message') or data.get('msg') or ""
            ts_str = data.get('timestamp') or data.get('time')
            
            if ts_str:
                try:
                    timestamp = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                    timestamp = timestamp.replace(tzinfo=None) # Keep naive for SIEM comparison
                    return {'timestamp': timestamp, 'ip': ip, 'event_type': event_type, 'message': message}
                except ValueError:
                    pass
        except json.JSONDecodeError:
            pass
        return None

class WindowsEventParser(BaseParser):
    """Parses a simplified Windows Event Log CSV line."""
    def __init__(self):
        self.pattern = re.compile(r'^(.*?),\s*(.*?),\s*(\d+),\s*(\d+\.\d+\.\d+\.\d+),\s*(.*)$')

    def parse(self, line):
        match = self.pattern.match(line)
        if match:
            ts_str, provider, event_id, ip, msg = match.groups()
            
            # Normalize event IDs to SIEM actions
            event_type = f"WIN_EVT_{event_id}"
            if event_id == "4625":
                event_type = "LOGIN_FAILED"
            elif event_id == "4624":
                event_type = "LOGIN_SUCCESS"
                
            try:
                timestamp = datetime.strptime(ts_str, '%m/%d/%Y %H:%M:%S')
                return {'timestamp': timestamp, 'ip': ip, 'event_type': event_type, 'message': msg}
            except ValueError:
                pass
        return None

class ParserFactory:
    """Auto-detects the correct parser based on file content."""
    def __init__(self):
        self.available_parsers = [
            JsonParser(),          # Try JSON first (safest)
            ApacheParser(),
            WindowsEventParser(),
            SyslogParser(),
            CustomParser()         # Fallback to our custom format
        ]

    def get_parser(self, file_path):
        """Reads the first line of the file and tests all parsers to find a match."""
        if not os.path.exists(file_path):
            return CustomParser()

        try:
            with open(file_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Test against all parsers
                    for parser in self.available_parsers:
                        if parser.parse(line) is not None:
                            print(f"[*] ParserFactory: Auto-detected log format -> {parser.__class__.__name__}")
                            return parser
                    
                    print("[!] ParserFactory: Could not detect log format. Falling back to CustomParser.")
                    return CustomParser()
                    
            return CustomParser()
        except Exception as e:
            print(f"[!] ParserFactory Error: {e}")
            return CustomParser()
