import boto3
import json
from collections import defaultdict
from datetime import datetime, timedelta


HIGH_RISK_ACTIONS = {
    "CreateUser",
    "CreateAccessKey",
    "AttachUserPolicy",
    "PutUserPolicy",
    "UpdateAssumeRolePolicy",
}


def get_cloudtrail_events(hours=24):
    client = boto3.client("cloudtrail")
    end = datetime.utcnow()
    start = end - timedelta(hours=hours)
    events = []

    for page in client.get_paginator("lookup_events").paginate(StartTime=start, EndTime=end):
        events.extend(page.get("Events", []))

    return events


def detect_anomalies(events):
    findings = []
    user_activity = defaultdict(list)

    for event in events:
        username = event.get("Username", "Unknown")
        action = event.get("EventName", "Unknown")
        user_activity[username].append(action)

        if action in HIGH_RISK_ACTIONS:
            findings.append(
                {
                    "severity": "HIGH",
                    "user": username,
                    "action": action,
                    "standard": "NIST 800-53 SI-4",
                    "description": "High-risk IAM activity detected",
                }
            )

    for user, actions in user_activity.items():
        if len(actions) > 100:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "user": user,
                    "action": "EXCESSIVE_API_ACTIVITY",
                    "count": len(actions),
                    "standard": "NIST 800-53 AU-6",
                    "description": f"User made {len(actions)} API calls in 24 hours",
                }
            )

    return findings


if __name__ == "__main__":
    report = {
        "generated_at": datetime.utcnow().isoformat(),
        "total_threats": 0,
        "findings": detect_anomalies(get_cloudtrail_events()),
    }
    report["total_threats"] = len(report["findings"])

    with open("threat_report.json", "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print(json.dumps(report, indent=2))
