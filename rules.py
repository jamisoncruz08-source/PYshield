# rules.py

EVENT_RULES = {

    "HIGH_TRAFFIC": {
        "category": "TRAFFIC",
        "severity": "HIGH",
        "action": "BLOCK",
        "mitre": {
            "tactic": "Impact",
            "technique": "T1498",
            "name": "Network Denial of Service"
        }
    },

    "PORT_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "SYN_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "ACK_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "FIN_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "NULL_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "XMAS_SCAN": {
        "category": "RECON",
        "severity": "MEDIUM",
        "action": "ALERT",
        "mitre": {
            "tactic": "Reconnaissance",
            "technique": "T1046",
            "name": "Network Service Scanning"
        }
    },

    "ARP_SPOOF": {
        "category": "NETWORK",
        "severity": "HIGH",
        "action": "ALERT",
        "mitre": {
            "tactic": "Credential Access",
            "technique": "T1557.002",
            "name": "ARP Cache Poisoning"
        }
    },

    "DNS_FLOOD": {
        "category": "NETWORK",
        "severity": "HIGH",
        "action": "ALERT",
        "mitre": {
            "tactic": "Impact",
            "technique": "T1498",
            "name": "Network Denial of Service"
        }
    }
}