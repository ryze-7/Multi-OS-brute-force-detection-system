# SOC Alert Response Playbook
## SSH/RDP Brute Force Attack

### When Alert Fires

**Alert Name**: Multi-OS Brute Force Detected
**Severity**: HIGH
**SLA**: Respond within 15 minutes

---

### Step 1: Immediate Investigation (5 min)

1. **View Dashboard**
   - Go to: Dashboards → Multi-OS Brute Force Detection
   - Identify: Which device, how many attempts, when

2. **Confirm Real Attack**
```spl
   index=main src_ip=[ALERT_IP] status=Failed
   | stats count, dc(user) as unique_users
   | where count >= 5 AND unique_users >= 2
```
   - Multiple users = brute force
   - Single user = false positive (user typo)

3. **Check for Success**
```spl
   index=main src_ip=[ALERT_IP] status=Accepted
   | stats count by user
```
   - If count > 0 → **CRITICAL: Attacker got in**
   - If count = 0 → Attack blocked, proceed to containment

---

### Step 2: Containment (10 min)

**If No Successful Login** (Attack Blocked):
- Block source IP in firewall (24-hour rule)
- Document in ticket: "SSH brute force from [IP] - 15 attempts blocked"
- Monitor for repeat attempts

**If Successful Login Detected** (CRITICAL):
- **ESCALATE immediately to SOC L2/L3**
- Reset affected user's password
- Force logout active sessions
- Check for lateral movement:
```spl
  index=main user=[COMPROMISED_USER] status=Accepted
  | stats count by src_ip
```
- Review privileged commands:
```spl
  index=main user=[COMPROMISED_USER] (sudo OR su)
```

---

### Step 3: Documentation

Create ticket with:
- **Title**: SSH/RDP Brute Force from [IP] - [Timestamp]
- **Severity**: High
- **Details**:
  - Attack source IP
  - Target device(s)
  - Attempts count & time window
  - Successful logins: Yes/No
  - Actions taken

---

### Step 4: Post-Incident

- [ ] Add malicious IP to watch list
- [ ] Alert if IP returns
- [ ] Review user account security (if compromised)
- [ ] Check for similar patterns (copycat attacks)

---

### Escalation Criteria

**Escalate to L2/L3 if**:
- Successful login from attack IP
- Lateral movement detected
- Privileged commands after compromise
- Same IP attacking multiple devices

---

### Quick Reference

| Scenario | Action | Severity |
|----------|--------|----------|
| 5+ failed, 2+ users, no success | Block IP, document | Medium |
| 5+ failed, 2+ users, 1+ success | Escalate, reset password | CRITICAL |
| Same user failed 5x | Monitor, may be typo | Low |
| Different IP same attack next hour | New threat, block both | Medium |
