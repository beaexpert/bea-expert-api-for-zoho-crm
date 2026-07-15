import logging
from flask import Flask, request, jsonify
import zcatalyst_sdk

# Import the beA.expert API script
import bea_api 

app = Flask(__name__)

@app.route('/fetch_bea_messages', methods=['POST'])
def fetch_bea_messages():
    # Initialize Catalyst SDK for Zoho context
    catalyst_app = zcatalyst_sdk.initialize()
    
    # Extract payload sent from Zoho CRM
    req_data = request.get_json()
    sw_token_b64 = req_data.get('sw_token_b64') 
    sw_pin = req_data.get('sw_pin')
    postbox_id = req_data.get('postbox_id')
    
    if not all([sw_token_b64, sw_pin, postbox_id]):
        return jsonify({"status": "error", "message": "Missing credentials or postbox ID"}), 400

    try:
        # Step 1: Login to beA.expert API using the provided module
        token, safe_id, session_key = bea_api.bex_login("", sw_pin, sw_token_b64)
        
        # Step 2: Fetch the inbox folder overview
        folder_token, messages_struct = bea_api.bea_get_folderoverview(token, postbox_id, session_key)
        
        # Step 3: Format the output for Zoho Deluge
        message_list = []
        if messages_struct:
            for msg in messages_struct:
                message_list.append({
                    "messageId": msg.messageId,
                    "subject": msg.decSubject if hasattr(msg, 'decSubject') else "No Subject",
                    "sender": getattr(msg, 'sender', 'Unknown')
                })
                
        # Step 4: Safely Logout
        bea_api.bea_logout(token)
        
        return jsonify({
            "status": "success",
            "messages_count": len(message_list),
            "data": message_list
        }), 200

    except Exception as e:
        logging.error(f"Failed to fetch beA messages: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500