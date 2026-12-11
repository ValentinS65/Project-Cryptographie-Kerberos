import random
from flask import Flask, jsonify, request

import logging
import argparse
import os
import json
import time
import sqlite3
# from utils import encrypt_data
from AES import encrypt_data, decrypt_data, get_random_key
from helper import *

import Base64 as B64

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(message)s", filename="master.log"
)
DB_PATH = "Kerberos.db"
SKEW = 300 

def parse_decrypted_token(token):
    fields = token.split(",")
    return {f.split(":")[0]: f.split(":")[1] for f in fields}


class ServiceTokenGrantor:
    def __init__(self, name, port):
        self.name = name
        self.port = int(port)
        self.app = Flask(self.name)
        self.lifespan = None

        with open("config.json", "r") as f:
            config = json.load(f)
            self.password = self.get_or_create_tgs_key()
            self.lifespan = config.get("lifespan")

        init_db()
        self.setup_routes()

    def get_or_create_tgs_key(self):
        con = get_db()
        row = con.execute("SELECT service_password FROM services WHERE service_name = 'krbtgt'").fetchone()
        if row:
            con.close()
            return row["service_password"]
        key = get_random_key()
        con.execute("INSERT INTO services (service_name, service_password) VALUES ('krbtgt', ?)", (str(key),))
        con.commit()
        con.close()
        return str(key)


    def setup_routes(self):
        @self.app.route("/get_access")
        def get_access():
            return jsonify({"status": "Access granted"})

        @self.app.route("/get_service_token")
        def get_service_token():
            print("coucou")
            username = request.args.get("username")
            service_name = request.args.get("service_name")
            client_id = request.args.get("client_id")
            auth_token_B64 = request.args.get("auth_token_B64")
            authenticator = request.args.get("authenticator")
            auth_token=B64.decode_base64(auth_token_B64.encode("utf-8"))
            authenticator = B64.decode_base64(authenticator.encode("utf-8"))
            if not all([username, service_name, client_id, auth_token, authenticator]):
                return jsonify({"error": "username, service_name, client_id, auth_token and authenticator are required"})
            print("coucou 2")

            user = find_user(username)
            if user is None:
                return jsonify({"error": "User not found"})
            print("coucou 3")

            # Vérifie que le TGT vient bien de l'AS : il est chiffré avec la clé du client
            try:
                decrypted_token = decrypt_data(auth_token, user["password"])
            except Exception as e:
                logging.error("Unable to decrypt auth token: {}".format(e))
                return jsonify({"error": "Unable to decrypt auth token"})
            print("coucou 4")
            payload = parse_packet2(decrypted_token)
            logging.info("TGT payload: {}".format(payload))

            service = find_service(service_name)
            if service is None:
                return jsonify({"error": "Service not found"})
            print("coucou 5")
            if username != payload.get("username"):
                return jsonify({"error": "Mismatch between username in packet and decrypted username"})
            print("coucou 6")
            if client_id != payload.get("client_id"):
                return jsonify({"error": "Mismatch between client ID in packet and decrypted client ID"})
            print("coucou 7")
            # Validité du TGT
            now = int(time.time())
            if now - int(payload.get("timestamp", 0)) > int(payload.get("lifespan", 0)):
                return jsonify({"error": "Auth token expired. Please reauthenticate"})
            print("coucou 8")
            # Vérifie l'authenticator (chiffré avec la clé de session AS)
            try:
                session_key_B64 = payload.get("auth_session_key").encode("utf-8")
                print("session key B64 :",session_key_B64)
                session_key = B64.decode_base64(session_key_B64)
                print("session key :" ,session_key)
                decrypted_authenticator = decrypt_data(
                    authenticator, session_key
                )
            except Exception as e:
                print(e)
                return jsonify({"error": "Invalid authenticator"})
            print("coucou 9")
            auth_dict = parse_packet2(decrypted_authenticator)
            logging.info("Authenticator: {}".format(auth_dict))

            if auth_dict.get("username") != username:
                return jsonify({"error": "Username in authenticator does not match"})
            print("coucou 10")
            if auth_dict.get("client_id") != client_id:
                return jsonify({"error": "Client ID in authenticator does not match"})
            print("coucou 11")
            # --- Anti-rejeu (extension) : timestamp + req_id dans le cache
            req_id = auth_dict.get("req_id")
            auth_timestamp = int(auth_dict.get("timestamp", 0))
            con = get_db()
            try:
                ok, msg = check_and_register_authenticator(con, client_id, req_id, auth_timestamp)
            finally:
                con.close()
            if not ok:
                logging.warning("Replay rejected for {}: {}".format(client_id, msg))
                return jsonify({"error": msg})
            print("coucou 12")
            # --- Émission du ticket de service
            service_session_key = get_random_key()          
            current_timestamp = str(now)

            service_token = ",".join(
                [
                    "username:" + username,
                    "service_name:" + service_name,
                    "client_id:" + client_id,
                    "timestamp:" + current_timestamp,
                    "lifespan:" + str(self.lifespan),
                    "service_session_key:" + B64.encode_base64(service_session_key),
                ]
            )
            encrypted_service_token = encrypt_data(service_token, service["service_password"])

            service_packet = "|".join(
                [
                    "service_token:" + B64.encode_base64(encrypted_service_token),
                    "service_session_key:" + B64.encode_base64(service_session_key),
                ]
            )
            auth_session_key = B64.decode_base64(payload.get("auth_session_key").encode("utf-8"))
            encrypted_service_packet = encrypt_data(service_packet, auth_session_key)
            print("coucou 13")

            return jsonify({"service_packet": B64.encode_base64(encrypted_service_packet)})

        @self.app.route("/get_service_name")
        def get_service_name():
            return jsonify({"service_name": self.name})

        # DEBUG functions --------------------------------------------------

        @self.app.route("/get_resource_file/<int:resource_id>")
        def get_resource_file(resource_id):
            resource = find_resource(resource_id)
            if resource is None:
                return jsonify({"error": "Resource not found"})
            return jsonify(dict(resource))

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

        @self.app.route("/set_user", methods=["POST"])
        def set_user():
            if request.content_type == "application/json":
                username = request.json.get("username")
                password = request.json.get("password")
            elif request.content_type == "application/x-www-form-urlencoded":
                username = request.form.get("username")
                password = request.form.get("password")
            else:
                return jsonify({"error": "Unsupported content type"})
            if not username or password is None:
                return jsonify({"error": "Username and password are required"})
            if find_user(username) is not None:
                return jsonify({"error": "User already exists"})
            insert_user(username, password)
            return jsonify({"status": "User added successfully", "data": {"username": username}})

        @self.app.route("/get_user")
        def get_user():
            username = request.args.get("username")
            user = find_user(username)
            if user is None:
                return jsonify({"error": "User not found"})
            return jsonify(dict(user))

        @self.app.route("/delete_user")
        def delete_user():
            username = request.args.get("username")
            if delete_user_by_name(username) == 0:
                return jsonify({"error": "User not found"})
            return jsonify({"status": "User deleted successfully"})

    def run(self, debug=True):
        self.app.run(debug=debug, port=self.port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", help="Name of the service", required=True)
    parser.add_argument("--port", help="Port number to run the service", required=True)
    args = parser.parse_args()

    try:
        app_instance = ServiceTokenGrantor(args.name, args.port)
        app_instance.run()
    except Exception as e:
        logging.error("Error in running the service: {}".format(e))
        raise e