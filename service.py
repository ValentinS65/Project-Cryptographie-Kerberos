import argparse
import logging
import sqlite3
import time
from helper import *
import Base64 as B64

from flask import Flask, jsonify, request

from AES import decrypt_data

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(message)s", filename="master.log"
)

SKEW = 300  # tolérance anti-rejeu en secondes

class ResourceServer:
    def __init__(self, name, password, port):
        self.name = name
        self.password = password  
        self.port = int(port)
        self.app = Flask(self.name)

        init_db()
        insert_service(self.name, self.password)
        insert_resource("test","test","test")
        self.setup_routes()

    def setup_routes(self):
        @self.app.route("/get_service_name")
        def get_service_name():
            return jsonify({"service_name": self.name})

        @self.app.route("/get_resource_file/<int:resource_id>")
        def get_resource_file(resource_id):
            access_token = request.args.get("access_token")
            username = request.args.get("username")
            client_id = request.args.get("client_id")
            authenticator = request.args.get("authenticator")
            access_token = B64.decode_base64(access_token)
            authenticator = B64.decode_base64(authenticator)
            print("patate")
            if not all([access_token, username, client_id, authenticator]):
                return jsonify({"error": "access_token, username, client_id and authenticator are required"})
            print("patate2")
            
            try:
                payload = parse_packet(decrypt_data(access_token, self.password))
                print(payload)
                logging.info("Service token payload: {}".format(payload))
            except Exception as e:
                return jsonify({"error": "Invalid service token"})
            print("patate3")

            if payload.get("service_name") != self.name:
                return jsonify({"error": "Ticket not issued for this service"})
            if payload.get("service_session_key") is None:
                return jsonify({"error": "Service session key missing in service token"})
            print("patate4")

            now = int(time.time())
            if now - int(payload.get("timestamp", 0)) > int(payload.get("lifespan", 0)):
                return jsonify({"error": "Service token expired. Please get a new service token"})

            try:
                decrypted_authenticator = decrypt_data(
                    authenticator, int(payload["service_session_key"])
                )
                auth_dict = parse_packet(decrypted_authenticator)
                logging.info("Authenticator: {}".format(auth_dict))
            except Exception:
                return jsonify({"error": "Invalid authenticator"})
            print("patate5")

            if auth_dict.get("username") != username:
                return jsonify({"error": "Username mismatch between ticket and authenticator"})
            if auth_dict.get("client_id") != client_id:
                return jsonify({"error": "Client ID mismatch between ticket and authenticator. Man in the middle attack suspected."})
            print("patate6")
            
            con = get_db()
            try:
                ok, msg = check_and_register_authenticator(
                    con, client_id, auth_dict.get("req_id"), int(auth_dict.get("timestamp", 0))
                )
                if not ok:
                    logging.warning("Rejected request for {}: {}".format(client_id, msg))
                    return jsonify({"error": msg})

                row = con.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
            finally:
                con.close()
            print("patate7")

            if row is None:
                return jsonify({"error": "Resource not found"})
            return jsonify(dict(row))

        @self.app.route("/set_resource_file", methods=["POST"])
        def set_resource_file():
            if request.content_type == "application/json":
                name = request.json.get("name")
                description = request.json.get("description")
                data = request.json.get("data")
            elif request.content_type == "application/x-www-form-urlencoded":
                name = request.form.get("name")
                description = request.form.get("description")
                data = request.form.get("data")
            else:
                return jsonify({"error": "Unsupported content type"})
            resource = insert_resource(name, description, data)
            return jsonify({"status": "Resource added successfully", "data": dict(resource)})

    def run(self, debug=True):
        self.app.run(debug=debug, port=self.port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", help="Name of the service", required=True)
    parser.add_argument("--password", help="Password of the service", type=int, required=True)
    parser.add_argument("--port", help="Port number to run the service", required=True)
    args = parser.parse_args()
    try:
        app_instance = ResourceServer(args.name, args.password, args.port)
        app_instance.run()
    except Exception as e:
        logging.error("Error in running the service: {}".format(e))
        raise e