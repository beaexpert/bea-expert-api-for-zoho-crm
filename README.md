# beA.expert API for ZOHO-CRM

This repository contains a connector designed to fetch messages from the beA.expert API and synchronize them into Zoho CRM. Because Zoho's native scripting language (Deluge) cannot execute Python natively, this connector uses Zoho Catalyst to host a Serverless Python Function that wraps the beA.expert Python library.

## Architecture

| Component | Execution Method | Purpose |
| --- | --- | --- |
| **Zoho Catalyst** | Python Serverless Function | Hosts the `beA.expert` library and exposes a RESTful webhook. |
| **Zoho CRM** | Deluge Script (`invokeurl`) | Triggers the Catalyst endpoint and stores the fetched messages in a Custom Module. |

## Deployment Setup

### Step 1: Deploy the Catalyst Function
1. Install the Zoho Catalyst CLI: `npm install -g zcatalyst-cli`
2. Run `catalyst login` and authenticate.
3. Run `catalyst init`, select **Functions**, and choose **Advanced I/O** (Python environment).
4. Copy the contents of the `catalyst_function/` directory into your initialized function folder.
5. Note: Ensure you rename your source script `bex_api_gitlab.py` to `bea_api.py`.
6. Run `catalyst deploy` and copy the generated Invocation URL.

### Step 2: Configure Zoho CRM
1. Create a Custom Module in Zoho CRM named **beA Messages** with fields for `Message ID`, `Subject`, and `Sender`.
2. Navigate to **Setup > Automation > Schedules** and create a new schedule.
3. Copy the Deluge script from `zoho_crm/fetch_messages.deluge` into the custom function editor.
4. Replace the placeholder URL and credentials with your Catalyst URL and beA.expert details.
5. Set the execution frequency (e.g., hourly).