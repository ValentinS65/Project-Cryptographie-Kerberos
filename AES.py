from AES_Python import AES


def encrypt_data(data,key):
    aes = AES(running_mode="ECB", key=key)

    return aes.enc(data_string=str(data)) 

def decrypt_data(data,key):
    aes = AES(running_mode="ECB", key=key)

    return aes.dec(data_string=str(data))

"""
data = 'azertyuiop'
enc_data = encrypt_data(data,'12341234123412341234123412341234')
dec_data = decrypt_data(enc_data,'12341234123412341234123412341234')
print("data", data, "\nenc_data", enc_data, "\ndec_data", dec_data)
"""