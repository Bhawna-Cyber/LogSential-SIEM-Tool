import time
from datetime import datetime
from collections import defaultdict
import os
from parsers import ParserFactory

class LogSential:
    """
    LogSential: A Console-Based SIEM Tool
    Analyzes log files to detect cybersecurity threats such as brute force attacks,
    suspiciously high request volumes, and abnormal login hours.
    """
    def __init__(self):
        # Import the dynamic RuleEngine and UEBA Engine
        from rule_engine import RuleEngine
        from behavior_engine import BehaviorEngine
        
        self.engine = RuleEngine()
        self.ueba = BehaviorEngine(learning_threshold=5)
        
        self.alerts = []
        self.total_events = 0

    def analyze_event(self, event):
        """
        Applies detection rules to an extracted event.
        Checks for time anomalies and evaluates dynamic rules via RuleEngine.
        """
        if not event:
            return
            
        ip = event['ip']
        timestamp = event['timestamp']

        # 1. Evaluate Dynamic Sigma-like Rules
        dynamic_alerts = self.engine.evaluate(event)
        for alert_msg in dynamic_alerts:
            self.alerts.append(alert_msg)
            print(f"\033[91m{alert_msg}\033[0m")
            
        # 2. UEBA Behavior Profiling
        ueba_alerts = self.ueba.evaluate(event)
        if ueba_alerts:
            # Increase risk score due to anomaly
            self.engine.risk_scores[ip] += 30
            current_score = self.engine.risk_scores[ip]
            
            risk_level = "LOW"
            if current_score > 30: risk_level = "MEDIUM"
            if current_score > 70: risk_level = "HIGH"
            
            for alert_msg in ueba_alerts:
                self.alerts.append(alert_msg)
                print(f"\033[93m{alert_msg}\033[0m") # Yellow for anomalies
            
            # Print updated risk score
            risk_msg = f"[RISK][{risk_level}] IP: {ip} | Score: {current_score}"
            self.alerts.append(risk_msg)
            print(f"\033[91m{risk_msg}\033[0m")

    def add_alert(self, message):
        """Adds an alert to our list and prints it clearly to the console."""
        # Ensure it has an [ALERT] tag if not already formatted
        if not message.startswith("[ALERT]"):
            alert_msg = f"[ALERT] {message}"
        else:
            alert_msg = message
        self.alerts.append(alert_msg)
        # Using ANSI escape codes to print alerts in red for visibility
        print(f"\033[91m{alert_msg}\033[0m")

    def analyze_file(self, file_path):
        """Reads a log file entirely and processes each line."""
        if not os.path.exists(file_path):
            print(f"Error: File {file_path} not found.")
            return

        print(f"Analyzing {file_path}...")
        
        # Auto-detect parser
        factory = ParserFactory()
        parser = factory.get_parser(file_path)
        
        with open(file_path, 'r') as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                
                event = parser.parse(line)
                if event:
                    self.total_events += 1
                    self.analyze_event(event)
                else:
                    if self.engine.debug:
                        print(f"[DEBUG] Unparseable line skipped: {line}")
                        
        print("Analysis complete.")

    def generate_report(self, output_file=None):
        """Generates a summary report of all findings."""
        if self.total_events == 0:
            print("No events analyzed yet. Please run an analysis first.")
            return

        report_lines = []
        report_lines.append("\n=== LogSential SIEM Summary Report ===")
        report_lines.append(f"Total Events Processed: {self.total_events}")
        report_lines.append(f"Total Alerts Generated: {len(self.alerts)}")
        
        report_lines.append("\n[!] Top Risky IPs:")
        if self.engine.risk_scores:
            # Sort by risk score descending
            sorted_risks = sorted(self.engine.risk_scores.items(), key=lambda item: item[1], reverse=True)
            for ip, score in sorted_risks:
                report_lines.append(f"  - {ip}: Score {score}")
        else:
            report_lines.append("  - No risky IPs identified.")
            
        report_lines.append("\n[!] Triggered Rules Summary:")
        if self.engine.alerts_triggered:
            for rule_name, count in self.engine.alerts_triggered.items():
                report_lines.append(f"  - {rule_name}: {count} alerts generated")
        else:
            report_lines.append("  - No dynamic rules triggered.")
        report_lines.append("======================================")
        
        report_text = "\n".join(report_lines)
        print(report_text)
        
        # If an output file path was provided, write the report and the raw alerts to it
        if output_file:
            try:
                with open(output_file, 'w') as f:
                    f.write(report_text)
                    f.write("\n\nDetailed Alerts:\n")
                    f.write("\n".join(self.alerts))
                print(f"\nReport successfully saved to {output_file}")
            except Exception as e:
                print(f"Error saving report: {e}")

    def simulate_real_time(self, file_path, delay=1.0):
        """Tails a file simulating real-time log ingestion."""
        if not os.path.exists(file_path):
            print(f"Error: File {file_path} not found.")
            return

        print(f"Starting real-time simulation on {file_path}... (Press Ctrl+C to stop)")
        
        factory = ParserFactory()
        parser = factory.get_parser(file_path)
        
        try:
            with open(file_path, 'r') as file:
                # Move to the end of the file
                file.seek(0, os.SEEK_END)
                while True:
                    line = file.readline()
                    if not line:
                        time.sleep(delay)
                        continue
                    
                    line = line.strip()
                    if line:
                        event = parser.parse(line)
                        if event:
                            self.total_events += 1
                            self.analyze_event(event)
                        else:
                            if self.engine.debug:
                                print(f"[DEBUG] Unparseable line skipped: {line}")
        except KeyboardInterrupt:
            print("\nReal-time simulation stopped.")

def display_menu():
    """Prints the console-based UI menu."""
    print("\n" + "="*45)
    print("            LogSential SIEM Tool")
    print("="*45)
    print(" 1. Analyze a log file (Batch Mode)")
    print(" 2. Simulate real-time monitoring (Tail Mode)")
    print(" 3. Generate summary report")
    print(" 4. Save report to file")
    print(" 5. Reset Engine State")
    print(" 6. Reload YAML Rules Dynamically")
    print(" 7. Toggle Debug Mode")
    print(" 8. Exit")
    print("="*45)

def main():
    siem = LogSential()
    
    while True:
        display_menu()
        choice = input("Enter your choice (1-8): ")
        
        if choice == '1':
            file_path = input("Enter log file path (default: sample_logs.txt): ")
            if not file_path:
                file_path = "sample_logs.txt"
            siem.analyze_file(file_path)
        elif choice == '2':
            file_path = input("Enter log file path to monitor (default: sample_logs.txt): ")
            if not file_path:
                file_path = "sample_logs.txt"
            siem.simulate_real_time(file_path)
        elif choice == '3':
            siem.generate_report()
        elif choice == '4':
            file_path = input("Enter output file name (default: report.txt): ")
            if not file_path:
                file_path = "report.txt"
            siem.generate_report(file_path)
        elif choice == '5':
            siem.engine.reset_state()
            # Note: We aren't resetting UEBA state here so it remembers the baseline, 
            # but we could if we wanted to retrain it completely.
            print("[*] Engine state has been reset.")
        elif choice == '6':
            print("[*] Reloading rules...")
            siem.engine.load_rules()
        elif choice == '7':
            siem.engine.debug = not siem.engine.debug
            siem.ueba.debug = not siem.ueba.debug
            status = "ENABLED" if siem.engine.debug else "DISABLED"
            print(f"[*] Debug mode is now {status}.")
        elif choice == '8':
            print("Exiting LogSential. Stay secure!")
            break
        else:
            print("Invalid choice. Please try again.")

if __name__ == "__main__":
    main()
