import random
from flask import Flask, jsonify, request

import argparse
import os
import json
import time

from AES import encrypt_data, get_random_key
import Base64 as B64
from helper import *

class AuthServer:
    def __init__(self,name,port):
        self.name=name
        self.port = int(port)
        self.app=Flask(self.name)

        with open("config.json", "r") as f:
            config = json.load(f)
            self.lifespan = config.get("lifespan")
        
        init_db()
        self.setup_routes()
    
    def setup_routes(self):

        """
        @self.app.before_request
        def service_init():
            db.create_all()
        """

        @self.app.route("/get_access")
        def get_access():
            return jsonify({"status": "Access granted"})

        @self.app.route("/get_auth_token")
        def get_auth_token():
            username = request.args.get("username")
            client_id = request.args.get("client_id")

            if not username or not client_id:
                return jsonify({"error": "Username and client_id are required"})

            user = find_user(username)
            if user is None:
                return jsonify({"error": "User not found"})
            
            current_timestamp_in_seconds_since_epoch = str(int(time.time()))
            auth_session_key = get_random_key()

            auth_token = ",".join(
                [
                    "username:" + username,
                    "client_id:" + client_id,
                    "timestamp:" + str(current_timestamp_in_seconds_since_epoch),
                    "lifespan:" + str(self.lifespan),
                    "auth_session_key:"
                    + B64.encode_base64(auth_session_key)
                ]
            )
            token = encrypt_data(auth_token, str(user["password"]))

            auth_packet = "|".join(
                [
                "auth_token:" + B64.encode_base64(token),
                "auth_session_key:" + B64.encode_base64(auth_session_key)
                ]
            )


            encrypted_auth_packet = encrypt_data(auth_packet, str(user["password"]))
            encoded_auth_packet = B64.encode_base64(encrypted_auth_packet)
            # print("password source + type", user['password'], type(user['password']),repr(user['password']),len(user['password']),"\n\nauth token", auth_token, "\n\nauth packet source", auth_packet, "\n\nlen + encrypted auth packet source", len(encrypted_auth_packet), encrypted_auth_packet)
            return jsonify({"auth_packet": encoded_auth_packet})

        @self.app.route("/get_service_name")
        def get_service_name():
            return jsonify({"service_name": self.name})

        # DEBUG functions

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
        app_instance = AuthServer(args.name, args.port)
        app_instance.run()
    except Exception as e:
        raise e