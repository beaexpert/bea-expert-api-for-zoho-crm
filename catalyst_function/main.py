import logging
import os
from flask import Flask, request, jsonify
import zcatalyst_sdk

# The beA.expert API library: bex_api.py, version 3.0, the same file as in
# https://gitlab.com/beaexpert/bea-api-python
import bex_api

# the debug output of the library contains tokens and keys: keep it out of the function log
bex_api.__DEBUG__ = False

# Address and bex-ident of the beA.expert API: environment variables of the Catalyst function,
# or the file private.config.ini beside bex_api.py
if os.environ.get("BEA_EXPERT_API_HOST") and os.environ.get("BEA_EXPERT_BEX_IDENT"):
    setattr(bex_api, "__config", {"BEA_EXPERT_API": {"HOST": os.environ["BEA_EXPERT_API_HOST"],
                                                     "BEX_IDENT": os.environ["BEA_EXPERT_BEX_IDENT"]}})

app = Flask(__name__)


def sender_name(msg):
    sender = getattr(msg, 'sender', None)
    for field in ('displayName', 'name', 'surname'):
        value = getattr(sender, field, '')
        if value:
            return value
    return 'Unknown'


@app.route('/fetch_bea_messages', methods=['POST'])
def fetch_bea_messages():
    # Initialize Catalyst SDK for Zoho context
    catalyst_app = zcatalyst_sdk.initialize()
    
    # Extract payload sent from Zoho CRM
    req_data = request.get_json()
    sw_token_b64 = req_data.get('sw_token_b64') 
    sw_pin = req_data.get('sw_pin')
    postbox_id = req_data.get('postbox_id')
    
    if not all([sw_token_b64, sw_pin]):
        return jsonify({"status": "error", "message": "Missing credentials"}), 400

    token = None
    try:
        # Step 1: Login to beA.expert API using the provided module
        # (the software token and its PIN are sent to the beA.expert API, which signs for you)
        token, safe_id, session_key = bex_api.bex_login("", sw_pin, sw_token_b64)

        # Step 2: Find the Posteingang (INBOX) of the postbox; without postbox_id the own postbox
        token, postboxes = bex_api.bea_get_postboxes(token)
        postbox_id = postbox_id or safe_id
        folder_id = next((f.id for b in postboxes if b.postboxSafeId == postbox_id
                          for f in b.folder if f.type == 'INBOX'), None)
        if not folder_id:
            return jsonify({"status": "error", "message": "Postbox not found or it has no Posteingang"}), 404

        # Step 3: Fetch the inbox folder overview
        token, messages_struct = bex_api.bea_get_folderoverview(token, folder_id, session_key)
        
        # Step 4: Format the output for Zoho Deluge
        message_list = []
        if messages_struct:
            for msg in messages_struct:
                message_list.append({
                    "messageId": msg.messageId,
                    "subject": msg.decSubject if hasattr(msg, 'decSubject') else "No Subject",
                    "sender": sender_name(msg)
                })
                
        return jsonify({
            "status": "success",
            "messages_count": len(message_list),
            "data": message_list
        }), 200

    except (Exception, SystemExit) as e:
        # the library ends with exit() when the API answers with an error: answer with an error instead
        logging.error(f"Failed to fetch beA messages: {type(e).__name__} {str(e)}")
        return jsonify({"status": "error", "message": "beA.expert API call failed"}), 500

    finally:
        # Step 5: Safely Logout
        if token:
            try:
                bex_api.bea_logout(token)
            except (Exception, SystemExit):
                pass
