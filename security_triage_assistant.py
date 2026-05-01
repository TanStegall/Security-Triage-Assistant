"""
Security Triage Assistant — 2-Agent Architecture Demo
======================================================
Agent 1: Security Analyzer  →  Summarizes alert + extracts indicators
Agent 2: Risk Assessor      →  Assigns risk level + recommends actions

Each agent is a function that calls the Anthropic API.
Agent 1's output is passed directly as input to Agent 2.
"""

import anthropic
import json
import sys

# ── Shared Anthropic client ────────────────────────────────────────────────────
client = anthropic.Anthropic()  # Reads ANTHROPIC_API_KEY from environment


# ══════════════════════════════════════════════════════════════════════════════
# AGENT 1 — Security Analyzer
# Responsibility: Parse a raw alert, write a clear summary, extract indicators.
# ══════════════════════════════════════════════════════════════════════════════
def agent1_security_analyzer(raw_alert: str) -> dict:
    """
    Takes a raw security alert string and returns a structured dict with:
      - summary:    human-readable one-paragraph summary
      - indicators: list of key threat indicators found in the alert
    """
    print("\n[Agent 1] Analyzing raw security alert...")

    # System prompt defines Agent 1's role and output contract
    system_prompt = """You are a Security Analyzer AI agent.
Your job is to read raw security alerts or log entries and produce:
1. A concise, clear summary of what happened (2-3 sentences).
2. A list of key threat indicators present in the alert.

Always respond with ONLY valid JSON in this exact format (no markdown, no extra text):
{
  "summary": "<2-3 sentence summary>",
  "indicators": ["indicator1", "indicator2", "..."]
}

Examples of indicators: failed login attempts, suspicious IP address,
brute force pattern, unknown user agent, malware signature, privilege escalation,
data exfiltration attempt, port scan, etc."""

    # Call the Anthropic API — this is Agent 1's "brain"
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=512,
        system=system_prompt,
        messages=[
            {"role": "user", "content": f"Analyze this security alert:\n\n{raw_alert}"}
        ],
    )

    raw_output = response.content[0].text.strip()

    # Parse the JSON response from Agent 1
    try:
        result = json.loads(raw_output)
    except json.JSONDecodeError:
        # Graceful fallback if the model returns something unexpected
        result = {
            "summary": raw_output,
            "indicators": ["Unable to extract structured indicators"],
        }

    return result


# ══════════════════════════════════════════════════════════════════════════════
# AGENT 2 — Risk Assessor
# Responsibility: Receive Agent 1's analysis and produce a risk verdict + actions.
# ══════════════════════════════════════════════════════════════════════════════
def agent2_risk_assessor(agent1_output: dict) -> dict:
    """
    Takes Agent 1's structured output and returns a structured dict with:
      - risk_level:           "Low" | "Medium" | "High" | "Critical"
      - risk_reasoning:       why this level was chosen
      - recommended_actions:  list of concrete steps to take
    """
    print("[Agent 2] Assessing risk based on Agent 1's analysis...")

    # Build a clear handoff message from Agent 1's output
    handoff_content = f"""Security Analysis from Agent 1:

Summary:
{agent1_output.get('summary', 'N/A')}

Identified Indicators:
{chr(10).join(f'- {ind}' for ind in agent1_output.get('indicators', []))}

Based on this analysis, assess the risk and recommend actions."""

    # System prompt defines Agent 2's role and output contract
    system_prompt = """You are a Risk Assessor AI agent working in a Security Operations Center (SOC).
You receive structured analysis from a Security Analyzer agent and must:
1. Assign a risk level: Low, Medium, High, or Critical.
2. Briefly explain your reasoning (1-2 sentences).
3. List 3-5 concrete, prioritized recommended actions.

Always respond with ONLY valid JSON in this exact format (no markdown, no extra text):
{
  "risk_level": "High",
  "risk_reasoning": "<1-2 sentence explanation>",
  "recommended_actions": [
    "Action 1 (most urgent)",
    "Action 2",
    "Action 3"
  ]
}

Risk level guidance:
- Low:      Informational, routine activity, no immediate threat.
- Medium:   Suspicious activity requiring monitoring and investigation.
- High:     Active threat indicators, requires immediate investigation.
- Critical: Confirmed breach or active attack, requires immediate containment."""

    # Call the Anthropic API — this is Agent 2's "brain"
    # NOTE: Agent 1's output becomes the user message here — this is the agent handoff.
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=512,
        system=system_prompt,
        messages=[
            {"role": "user", "content": handoff_content}
        ],
    )

    raw_output = response.content[0].text.strip()

    # Parse the JSON response from Agent 2
    try:
        result = json.loads(raw_output)
    except json.JSONDecodeError:
        result = {
            "risk_level": "Unknown",
            "risk_reasoning": raw_output,
            "recommended_actions": ["Manual review required"],
        }

    return result


# ══════════════════════════════════════════════════════════════════════════════
# ORCHESTRATOR — Runs both agents in sequence and prints results
# ══════════════════════════════════════════════════════════════════════════════
def run_triage(alert: str) -> None:
    """
    Orchestrates the 2-agent pipeline:
      raw_alert → Agent 1 → structured analysis → Agent 2 → risk verdict
    """
    DIVIDER = "─" * 60

    print(f"\n{'═' * 60}")
    print("  SECURITY TRIAGE ASSISTANT  |  2-Agent Pipeline")
    print(f"{'═' * 60}")
    print(f"\nRAW ALERT:\n  {alert}")

    # ── Step 1: Agent 1 analyzes the raw alert ─────────────────────────────
    agent1_result = agent1_security_analyzer(alert)

    print(f"\n{DIVIDER}")
    print("  AGENT 1 OUTPUT  —  Security Analyzer")
    print(DIVIDER)
    print(f"\nSummary:\n  {agent1_result.get('summary', 'N/A')}")
    print("\nKey Indicators:")
    for ind in agent1_result.get("indicators", []):
        print(f"  • {ind}")

    # ── Step 2: Agent 1's output is passed to Agent 2 ─────────────────────
    # This is the core multi-agent handoff — Agent 2 receives a structured
    # dict from Agent 1, not the raw alert. Each agent only sees what it needs.
    agent2_result = agent2_risk_assessor(agent1_result)

    print(f"\n{DIVIDER}")
    print("  AGENT 2 OUTPUT  —  Risk Assessor")
    print(DIVIDER)
    print(f"\nRisk Level:  {agent2_result.get('risk_level', 'N/A').upper()}")
    print(f"\nReasoning:\n  {agent2_result.get('risk_reasoning', 'N/A')}")
    print("\nRecommended Actions:")
    for i, action in enumerate(agent2_result.get("recommended_actions", []), 1):
        print(f"  {i}. {action}")

    print(f"\n{'═' * 60}\n")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN — Test cases + optional CLI input
# ══════════════════════════════════════════════════════════════════════════════
def main():
    # Hardcoded test cases that demonstrate different risk levels
    test_cases = [
        # High risk — brute force with privilege escalation
        "User account 'admin' had 47 failed login attempts in 3 minutes "
        "from IP 185.220.101.45 (Tor exit node), followed by a successful "
        "login and immediate access to /etc/shadow.",

        # Medium risk — off-hours access
        "Employee 'jsmith' logged in from IP 203.0.113.55 (geo: Vietnam) "
        "at 3:14 AM local time. Normal login pattern is 8 AM–6 PM from "
        "192.168.1.0/24. No MFA challenge was triggered.",

        # Low risk — routine scanner noise
        "Firewall blocked 12 connection attempts to port 22 from "
        "IP 10.0.0.99 over 30 seconds. Source is an internal network "
        "scanner running scheduled vulnerability assessments.",
    ]

    # If the user passes a CLI argument, use that as the alert
    if len(sys.argv) > 1:
        custom_alert = " ".join(sys.argv[1:])
        run_triage(custom_alert)
    else:
        # Otherwise run all three test cases
        print("\nRunning 3 demo test cases...\n")
        for i, alert in enumerate(test_cases, 1):
            print(f"\n>>> TEST CASE {i} of {len(test_cases)}")
            run_triage(alert)
            if i < len(test_cases):
                input("  Press Enter to continue to the next test case...")


if __name__ == "__main__":
    main()
