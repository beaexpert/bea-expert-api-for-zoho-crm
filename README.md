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
5. Set the environment variables `BEA_EXPERT_API_HOST` (the address of your beA.expert API access, with a `/` at the end) and `BEA_EXPERT_BEX_IDENT` (your bex-ident) for the function, or put a file `private.config.ini` beside `bex_api.py` (section `[BEA_EXPERT_API]`, keys `HOST` and `BEX_IDENT`).
6. Run `catalyst deploy` and copy the generated Invocation URL.

### Step 2: Configure Zoho CRM
1. Create a Custom Module in Zoho CRM named **beA Messages** with fields for `Message ID`, `Subject`, and `Sender`.
2. Navigate to **Setup > Automation > Schedules** and create a new schedule.
3. Copy the Deluge script from `zoho_crm/fetch_messages.deluge` into the custom function editor.
4. Replace the placeholder URL and credentials with your Catalyst URL and beA.expert details.
5. Set the execution frequency (e.g., hourly).

## Notes

- `postbox_id` is optional: without it the Posteingang of the token's own postbox is fetched.
- The function logs in with the "login without signature" of the beA.expert API: the software token and its PIN are sent to the API, which signs for you.

## Version

Version 1.1, built on the beA.expert API library 3.0 (`catalyst_function/bex_api.py` is the file of [bea-api-python](https://gitlab.com/beaexpert/bea-api-python), unchanged). Changes to the first version: the library is imported under its real name, the Posteingang is found through the postbox list (the SAFE ID is not a folder id), API address and bex-ident can be configured, an error of the API is answered as an error instead of ending the function.

Status: checked on 26.11.2026 with a simulated beA server and a stand-in for Zoho Catalyst (login, postboxes, Posteingang, fetching and decrypting messages); not yet run inside a real Zoho Catalyst system.

API documentation and subscription: [bea.expert/api/](https://bea.expert/api/)

## Licence

GPL-2.0 or BSD-3-Clause, at your option: see `LICENSE`.
