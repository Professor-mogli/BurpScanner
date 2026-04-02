# Burp Suite API Configuration Guide

This guide explains how to enable and configure the REST API for both Burp Suite Professional and Burp Suite Enterprise Edition to work with **BurpScan**.

---

## 🛡️ Burp Suite Professional Setup

### 1. Enable the REST API
1. Launch **Burp Suite Professional**.
2. Navigate to **Settings** (top right gear icon).
3. Go to **Suite** → **REST API**.
4. Check the box **"Service running"**.
5. Note the **API port** (default is `1337`).

### 2. Generate an API Key
1. In the same REST API settings window, click **"New"** under the API keys section.
2. An API key will be generated. **Copy this key** immediately.
3. Click **OK** to save the settings.

### 3. API URL Structure
For Burp Pro, the API URL follows this format:
`http://127.0.0.1:1337`

---

## 🏢 Burp Suite Enterprise Setup

### 1. Enable the API
1. Log in to your **Burp Suite Enterprise** web interface.
2. Navigate to **Settings** → **REST API**.
3. Ensure the REST API is enabled.

### 2. Generate a Library/API Key
1. Create a new API key (often called a "User API Key").
2. Assign the necessary permissions (at least the ability to create and view scans).
3. Copy the **API Key**.

### 3. API URL Structure
The Enterprise API URL typically looks like:
`http://<your-enterprise-host>:8080`

---

## 🚀 Connecting BurpScan

The easiest way to connect is using the built-in setup wizard:

```bash
burpscan setup
```

### Manual Configuration
Alternatively, you can use environment variables:

#### For Burp Pro:
```bash
export BURP_API_KEY="your_generated_key"
export BURP_API_URL="http://127.0.0.1:1337"
export BURP_EDITION="pro"
```

#### For Burp Enterprise:
```bash
export BURP_API_KEY="your_enterprise_token"
export BURP_API_URL="http://burp-server.local:8080"
export BURP_EDITION="enterprise"
```

---

## ❓ Troubleshooting

- **Connection Refused:** Ensure Burp Suite is actually running and the "Service running" checkbox is ticked.
- **Unauthorized:** Double-check your API key. In Burp Pro, remember that the key is unique to the instance.
- **Firewall:** If running Burp on a different machine, ensure the API port (1337 or 8080) is open in the firewall.
- **Loopback Address:** By default, Burp Pro listens on `127.0.0.1`. If you need to access it remotely, change the "Listen interface" in REST API settings to "All interfaces".
