import yaml
from collections import defaultdict
import os
from datetime import timedelta

class RuleEngine:
    """
    Phase 3 Sigma-like Rule Engine.
    Handles sliding timeframes, risk scoring, and XDR multi-event correlation.
    """
    def __init__(self, rule_file="rules.yaml", debug=False):
        self.rule_file = rule_file
        self.debug = debug
        self.rules = []
        
        # State tracking: rule_name -> ip -> list of timestamps
        self.state = defaultdict(lambda: defaultdict(list))
        
        # Duplicate prevention: rule_name -> set of IPs that triggered
        self.triggered_ips = defaultdict(set)
        
        # Risk scoring: ip -> total risk score
        self.risk_scores = defaultdict(int)
        
        # Correlation tracking: ip -> set of triggered rule names
        self.ip_triggered_rules = defaultdict(set)
        
        # Keep track if a correlation alert has already been fired for an IP
        self.correlation_fired = set()
        
        # Reporting: rule_name -> total alerts fired
        self.alerts_triggered = defaultdict(int)
        
        self.load_rules(self.rule_file)

    def reset_state(self):
        """Resets all tracking states. Useful for manual resets."""
        self.state.clear()
        self.triggered_ips.clear()
        self.risk_scores.clear()
        self.ip_triggered_rules.clear()
        self.correlation_fired.clear()
        self.alerts_triggered.clear()
        if self.debug:
            print("[DEBUG] Engine state has been reset.")

    def _validate_rule(self, rule):
        """Validates a rule dictionary. Returns True if valid, False otherwise."""
        if not isinstance(rule, dict):
            return False

        name = rule.get('name')
        if not name:
            print("[!] Warning: Skipping rule with missing 'name' field.")
            return False

        threshold = rule.get('threshold')
        if not isinstance(threshold, int) or threshold <= 0:
            print(f"[!] Warning: Rule '{name}' has invalid threshold.")
            return False

        timeframe = rule.get('timeframe')
        if not isinstance(timeframe, int) or timeframe <= 0:
            print(f"[!] Warning: Rule '{name}' has invalid timeframe. Must be > 0 seconds.")
            return False

        weight = rule.get('weight')
        if not isinstance(weight, int) or weight <= 0:
            print(f"[!] Warning: Rule '{name}' has invalid weight. Must be > 0.")
            return False

        severity = str(rule.get('severity', '')).upper()
        if severity not in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            print(f"[!] Warning: Rule '{name}' has invalid severity.")
            return False

        return True

    def load_rules(self, rule_file=None):
        """Loads and validates YAML rules into memory."""
        if rule_file:
            self.rule_file = rule_file

        if not os.path.exists(self.rule_file):
            print(f"Error: Rule file {self.rule_file} not found. Engine will have no rules.")
            self.rules = []
            return

        try:
            with open(self.rule_file, 'r') as f:
                data = yaml.safe_load(f)
                
            if not data or 'rules' not in data:
                print(f"[!] Warning: No 'rules' list found in {self.rule_file}.")
                self.rules = []
                return

            valid_rules = []
            for rule in data['rules']:
                if self._validate_rule(rule):
                    valid_rules.append(rule)
            
            self.rules = valid_rules
            print(f"[*] RuleEngine: Successfully loaded {len(self.rules)} valid rules from {self.rule_file}")

        except yaml.YAMLError as exc:
            print(f"Error parsing YAML in {self.rule_file}: {exc}")
        except Exception as e:
            print(f"Error loading rules from {self.rule_file}: {e}")

    def evaluate(self, event):
        """
        Matches an incoming event against all loaded, enabled rules.
        Handles sliding timeframe, risk scoring, and generates correlated alerts.
        """
        alerts = []
        if not event:
            return alerts
            
        ip = event.get('ip')
        event_type = event.get('event_type')
        timestamp = event.get('timestamp')

        if not timestamp:
            return alerts

        for rule in self.rules:
            # 1. Check if rule is enabled
            if not rule.get('enabled', False):
                continue

            rule_name = rule.get('name')

            if self.debug:
                print(f"[DEBUG] Evaluating rule: {rule_name} for IP {ip}")

            # 2. Evaluate filter conditions
            rule_event_type = rule.get('event_type')
            if rule_event_type and event_type != rule_event_type:
                continue

            # 3. Check if we already alerted on this IP for this rule
            if ip in self.triggered_ips[rule_name]:
                if self.debug:
                    print(f"[DEBUG] Skipping {rule_name} for {ip} - alert already fired.")
                continue

            # 4. Extract rule properties
            threshold = rule.get('threshold')
            timeframe = rule.get('timeframe')
            severity = str(rule.get('severity')).upper()
            weight = rule.get('weight')

            # 5. Update timeframe state for this IP
            self.state[rule_name][ip].append(timestamp)

            # 6. Clean out old timestamps outside the sliding window
            cutoff_time = timestamp - timedelta(seconds=timeframe)
            self.state[rule_name][ip] = [ts for ts in self.state[rule_name][ip] if ts >= cutoff_time]
            
            current_count = len(self.state[rule_name][ip])

            # 7. Check if threshold is crossed within timeframe
            if current_count >= threshold:
                # Mark this IP as triggered so we don't alert again for this specific rule
                self.triggered_ips[rule_name].add(ip)
                self.alerts_triggered[rule_name] += 1
                
                # Update Risk Score
                self.risk_scores[ip] += weight
                current_score = self.risk_scores[ip]
                risk_level = "LOW"
                if current_score > 30: risk_level = "MEDIUM"
                if current_score > 70: risk_level = "HIGH"

                # Generate Standard Alert
                alert_msg = f"[ALERT][{severity}] Rule: {rule_name} | IP: {ip} | Count: {current_count}"
                alerts.append(alert_msg)
                
                # Generate Risk Score Alert
                risk_msg = f"[RISK][{risk_level}] IP: {ip} | Score: {current_score}"
                alerts.append(risk_msg)

                # 8. Event Correlation (XDR Logic)
                self.ip_triggered_rules[ip].add(rule_name)
                
                # If IP triggers multiple rules, and we haven't fired a correlation alert yet
                if len(self.ip_triggered_rules[ip]) >= 2 and ip not in self.correlation_fired:
                    self.correlation_fired.add(ip)
                    corr_rules = "\n  - ".join(self.ip_triggered_rules[ip])
                    corr_msg = (
                        f"\n[CORRELATED ALERT][CRITICAL]\n"
                        f"Multiple suspicious activities detected from {ip}:\n"
                        f"  - {corr_rules}\n"
                    )
                    alerts.append(corr_msg)

        return alerts
