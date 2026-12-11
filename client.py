import argparse
import requests
import random
import time
import uuid

from AES import decrypt_data, encrypt_data
import Base64 as B64
from helper import *

def build_authenticator(username, client_id, session_key):
    content = ",".join(
        [
            "username:" + username,
            "client_id:" + client_id,
            "timestamp:" + str(int(time.time())),
            "req_id:" + str(uuid.uuid4()),
        ]
    )
    return encrypt_data(content, session_key)


def get_auth_packet(auth_server, username, client_id):
    response = requests.get(
        f"{auth_server}/get_auth_token",
        params={"username": username, "client_id": client_id},
    )
    if response.status_code != 200:
        return None
    return response.json().get("auth_packet")


def get_service_packet(username, auth_token_B64, resource_serv_name, sgt_server_url, client_id, authenticator):
    response = requests.get(
        f"{sgt_server_url}/get_service_token",
        params={
            "username": username,
            "service_name": resource_serv_name,
            "client_id": client_id,
            "auth_token_B64": auth_token_B64,
            "authenticator": authenticator,
        },
    )
    if response.status_code != 200:
        print("Response error:", response.status_code, response.json())
        return None
    return response.json().get("service_packet")

    if response.status_code != 200:
        print("Response error:",response.status_code )
        return None
    return response.json().get("service_packet")

def main(args):
    username = args.username
    client_id = str(random.randint(10000, 1000000))
    commands = ["gat (get auth token)", "gst (get service token)", "get (get resource)", "exit"]

    auth_server = args.auth or "http://localhost:5000"
    sgt_server_url = args.sgt or "http://localhost:5025"
    resource_server = args.resource or "http://localhost:5050"

    password = None
    auth_session_key = None
    auth_token = None
    service_session_key = None
    service_token = None

    while True:

        message = input("> ").strip()
        if not message:
            continue
        tokens = message.split()
        command, params = tokens[0], tokens[1:]

        if command == "gat":
            auth_packet = get_auth_packet(auth_server, username, client_id)
            if auth_packet is None:
                print("Cannot get auth packet. Check the username, or the auth server may be down.")
                continue

            password = input("Enter password: ")
            if not password:
                print("You must enter a password to run 'gat'")
                continue

            try:
                # Décryptage avec la clé dérivée du mot de passe
                decoded_data = B64.decode_base64(auth_packet.encode("utf-8"))
                decrypted_data = decrypt_data(decoded_data, password)
                parsed = parse_packet(decrypted_data.decode("utf-8"))
                auth_token_B64 = parsed.get("auth_token")
                auth_token = B64.decode_base64(auth_token_B64.encode("utf-8"))
                auth_session_key = B64.decode_base64(parsed.get("auth_session_key").encode("utf-8"))
                # print("password + type", password, type(password), repr(password), len(password), "\n\nauth packet", auth_packet, "\n\ndecrypted data", decrypted_data, "\n\nparsed", parsed, "\n\nauth token",auth_token)
            except Exception as e:
                print("Wrong password or corrupted packet:", e)
                continue

            # Décryptage du TGT (chiffré avec la clé du client, pas la session)
            print("Decrypted auth token:", decrypt_data(auth_token, str(password)).decode("utf-8"))
            print("Auth session key:", auth_session_key)

        elif command == "gst":
            try:
                resource_serv_name = params[0]
            except IndexError:
                print("Usage: gst <resource server name>")
                continue

            if auth_session_key is None or auth_token is None:
                print("You must run 'gat' before 'gst'")
                continue

            authenticator = B64.encode_base64(build_authenticator(username, client_id, auth_session_key))
            print("username : ", username ,  "\n\n auth_token_B64",auth_token_B64, "\n\nresource_serv_name :", resource_serv_name, "\n\nsgt_server_url :", sgt_server_url, "\n\nclient_id :" ,client_id,"\n\nauthenticator",authenticator)

            service_packet = get_service_packet(
                username, auth_token_B64, resource_serv_name, sgt_server_url, client_id, authenticator
            )
            print("service_packet", service_packet)
            if service_packet is None:
                print("Cannot get service token.")
                continue

            try:
                decoded_packet = B64.decode_base64(service_packet.encode("utf-8"))
                parsed = parse_packet(decrypt_data(decoded_packet, auth_session_key))
            except Exception as e:
                print("Cannot decrypt service token:", e)
                continue
            print("COUCOU PATATA")
            
            service_token = parsed.get("service_token")
            print("COUCOU PATATA 2")


            service_session_key = B64.decode_base64(parsed.get("service_session_key").encode())
            print("Service session key:", service_session_key)
            print("Service token:", service_token)

        elif command == "get":
            try:
                resource_id = params[0]
            except IndexError:
                print("Usage: get <resource id>")
                continue

            if service_session_key is None or service_token is None:
                print("You must run 'gst' before 'get'")
                continue

            authenticator = B64.encode_base64(build_authenticator(username, client_id, service_session_key))
            response = requests.get(
                f"{resource_server}/get_resource_file/{resource_id}",
                params={
                    "access_token": service_token,
                    "username": username,
                    "client_id": client_id,
                    "authenticator": authenticator,
                },
            )
            if response.status_code != 200:
                print("Error:", response.json())
                continue
            print(response.json())

        elif command == "exit":
            print("Exiting client")
            break
        else:
            print("Unknown command. Available:", ", ".join(commands))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Client program")
    parser.add_argument("--username", help="Username of the client", required=True)
    parser.add_argument("--auth", help="Auth server URL", required=False)
    parser.add_argument("--resource", help="Resource server URL", required=False)
    parser.add_argument("--sgt", help="Service token grantor URL", required=False)
    main(parser.parse_args())