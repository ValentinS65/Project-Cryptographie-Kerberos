from AES_Python import AES


def encrypt_data(data,key):
    aes = AES(r_mode="ECB", key=key)

    return aes.enc(str(data))

def decrypt_data(data,key):
    aes = AES(r_mode="ECB", key=key)

    return aes.dec(str(data))