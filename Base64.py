import base64

def encode_base64(data):
    encoded = base64.standard_b64encode(data).decode("ascii")
    return encoded

def decode_base64(data):
    decoded = base64.b64decode(data)
    return decoded