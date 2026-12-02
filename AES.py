from AES_Python import AES


def encrypt_data(data,key):
    aes = AES(running_mode="ECB", key=key)

    return aes.enc(data_string=str(data)) 

def decrypt_data(data,key):
    aes = AES(running_mode="ECB", key=key)

    return aes.dec(data_string=str(data))